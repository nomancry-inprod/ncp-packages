mod router
import lifecycle
import db
import observability
import auth_ratelimit
import veil_bridge

// Production HTTP/1.1 router with security headers, RFC 9457 Problem+JSON errors,
// drain gate, per-IP rate limiter, JWT/OIDC auth middleware, Veil ephemeral lease broker,
// SQL guard, and observability endpoints.

pub struct BackendState {
    service_name: str,
    lc: Lifecycle,
    pool: DbPool,
    auth: AuthPolicy,
    limiter: RateLimiter,
    veil: VeilBrokerState,
    req_seq: i64,
    total_5xx: i64,
    auth_denied: i64,
}


#[derive(Json, OpenApi, Validate)]
pub struct CreateItemInput {
    name: str,
    price: f64,
    sku: opt[str],
}

#[derive(Json, OpenApi, Validate)]
pub struct ItemRecord {
    id: i64,
    name: str,
    price: f64,
}

pub fn strip_query(path: str) -> str {
    let parts: vec[str] = str_split(path, "?")
    for p in parts {
        return p
    }
    return path
}

pub fn query_param(path: str, key: str) -> opt[str] {
    let parts: vec[str] = str_split(path, "?")
    if parts.len() < 2 {
        return None
    }
    let pairs: vec[str] = str_split(parts[1], "&")
    let prefix: str = str_concat(key, "=")
    for kv in pairs {
        if str_starts_with(kv, prefix) {
            return Some(str_slice(kv, str_len(prefix), str_len(kv)))
        }
    }
    return None
}

pub fn match_path_param(path: str, prefix: str) -> opt[str] {
    let clean: str = strip_query(path)
    if !str_starts_with(clean, prefix) {
        return None
    }
    let rest: str = str_slice(clean, str_len(prefix), str_len(clean))
    if str_len(rest) == 0 || str_contains(rest, "/") {
        return None
    }
    return Some(rest)
}

pub fn render_openapi_spec(service_name: str) -> str {
    let create_schema: str = CreateItemInput_openapi_schema()
    let item_schema: str = ItemRecord_openapi_schema()
    let p1: str = str_concat("{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"", str_concat(service_name, "\",\"version\":\"0.3.0\"},\"paths\":{\"/healthz\":{\"get\":{\"summary\":\"Liveness probe\"}},\"/readyz\":{\"get\":{\"summary\":\"Readiness probe\"}},\"/api/v1/items\":{\"post\":{\"summary\":\"Create item\"}},\"/api/v1/items/{id}\":{\"get\":{\"summary\":\"Get item by ID\"}},\"/api/v1/events\":{\"get\":{\"summary\":\"Server-Sent Events stream\"}},\"/api/v1/ws\":{\"get\":{\"summary\":\"WebSocket upgrade\"}}},\"components\":{\"schemas\":{\"CreateItemInput\":"))
    let p2: str = str_concat(create_schema, str_concat(",\"ItemRecord\":", str_concat(item_schema, "}}}")))
    return str_concat(p1, p2)
}

pub fn render_docs_html(service_name: str) -> str {
    return str_concat(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>",
        str_concat(
            service_name,
            " API Docs</title><style>body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;background:#0f172a;color:#e2e8f0}pre{background:#1e293b;padding:1rem;border-radius:8px;overflow:auto}</style></head><body><h1>Nomancry Backend API Docs</h1><p>OpenAPI 3.1 schema: <a href=\"/openapi.json\" style=\"color:#38bdf8\">/openapi.json</a></p><pre id=\"spec\">Loading...</pre><script>fetch('/openapi.json').then(r=>r.json()).then(d=>{document.getElementById('spec').textContent=JSON.stringify(d,null,2)});</script></body></html>",
        ),
    )
}

pub struct HttpRequest {
    method: str,
    path: str,
    body: str,
    auth_header: str,
    client_ip: str,
}

pub struct HttpResponse {
    status: i64,
    content_type: str,
    trace_id: str,
    retry_after_s: i64,
    body: str,
    access_log: str,
    state: BackendState,
}

pub fn new_backend_state_with_limits(
    service_name: str,
    max_in_flight: i64,
    max_db_conns: i64,
    rate_limit_per_ip: i64,
    now_s: i64,
) -> BackendState {
    let lc0: Lifecycle = mark_ready(new_lifecycle(max_in_flight))
    let p0: DbPool = new_db_pool("postgres", max_db_conns)
    let m1: MigrationResult = apply_migration(p0, "0001_init_items", "CREATE TABLE items (id BIGINT PRIMARY KEY, name TEXT NOT NULL)")
    let auth0: AuthPolicy = new_auth_policy("https://auth.nomancry.internal", service_name, "db:read", secret("nc-jwt-dev-signing-key-v1"))
    let rl0: RateLimiter = new_rate_limiter(60, rate_limit_per_ip, now_s)
    let veil0: VeilBrokerState = new_veil_broker(secret("nc-veil-master-key-v1"))
    return BackendState {
        service_name: service_name,
        lc: lc0,
        pool: m1.pool,
        auth: auth0,
        limiter: rl0,
        veil: veil0,
        req_seq: 0,
        total_5xx: 0,
        auth_denied: 0,
    }
}

pub fn new_backend_state(service_name: str, max_in_flight: i64, max_db_conns: i64) -> BackendState {
    return new_backend_state_with_limits(service_name, max_in_flight, max_db_conns, 60, 0)
}

fn problem_json(status: i64, title: str, detail: str, trace_id: str) -> str {
    return str_concat(
        "{\"type\":\"about:blank\",\"title\":\"",
        str_concat(
            title,
            str_concat(
                "\",\"status\":",
                str_concat(
                    i64_to_str(status),
                    str_concat(
                        ",\"detail\":\"",
                        str_concat(detail, str_concat("\",\"trace_id\":\"", str_concat(trace_id, "\"}"))),
                    ),
                ),
            ),
        ),
    )
}

fn status_reason(status: i64) -> str {
    if status == 101 {
        return "Switching Protocols"
    }
    if status == 200 {
        return "OK"
    }
    if status == 201 {
        return "Created"
    }
    if status == 204 {
        return "No Content"
    }
    if status == 422 {
        return "Unprocessable Entity"
    }
    if status == 400 {
        return "Bad Request"
    }
    if status == 401 {
        return "Unauthorized"
    }
    if status == 403 {
        return "Forbidden"
    }
    if status == 404 {
        return "Not Found"
    }
    if status == 429 {
        return "Too Many Requests"
    }
    if status == 503 {
        return "Service Unavailable"
    }
    return "Internal Server Error"
}

pub fn format_http_response(resp: HttpResponse) -> str {
    let head: str = str_concat(
        "HTTP/1.1 ",
        str_concat(i64_to_str(resp.status), str_concat(" ", str_concat(status_reason(resp.status), "\r\n"))),
    )
    if resp.status == 101 {
        let ws_hdrs: str = str_concat(
            "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: nc-ws-accepted\r\nX-Trace-Id: ",
            str_concat(resp.trace_id, "\r\n\r\n"),
        )
        return str_concat(head, ws_hdrs)
    }
    let retry_hdr: str = if resp.retry_after_s > 0 {
        str_concat("Retry-After: ", str_concat(i64_to_str(resp.retry_after_s), "\r\n"))
    } else {
        ""
    }
    let hdrs: str = str_concat(
        str_concat("Content-Type: ", str_concat(resp.content_type, "\r\n")),
        str_concat(
            str_concat("Content-Length: ", str_concat(i64_to_str(str_len(resp.body)), "\r\n")),
            str_concat(
                str_concat("X-Trace-Id: ", str_concat(resp.trace_id, "\r\n")),
                str_concat(
                    str_concat("X-Request-Id: ", str_concat(resp.trace_id, "\r\n")),
                    str_concat(
                        retry_hdr,
                        "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-Request-Id\r\nStrict-Transport-Security: max-age=63072000; includeSubDomains\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self' 'unsafe-inline'\r\nConnection: close\r\n\r\n",
                    ),
                ),
            ),
        ),
    )
    return str_concat(str_concat(head, hdrs), resp.body)
}

fn update_state(
    st: BackendState,
    lc: Lifecycle,
    pool: DbPool,
    limiter: RateLimiter,
    veil: VeilBrokerState,
    seq: i64,
    total_5xx: i64,
    auth_denied: i64,
) -> BackendState {
    return BackendState {
        service_name: st.service_name,
        lc: lc,
        pool: pool,
        auth: st.auth,
        limiter: limiter,
        veil: veil,
        req_seq: seq,
        total_5xx: total_5xx,
        auth_denied: auth_denied,
    }
}

pub fn handle_request(st: BackendState, req: HttpRequest, now_s: i64) -> HttpResponse {
    let seq: i64 = st.req_seq + 1
    let trace_id: str = make_trace_id(st.service_name, seq, now_s)

    // Operational liveness/readiness/metrics endpoints bypass auth & rate-limit
    if str_eq(req.method, "GET") && str_eq(req.path, "/healthz") {
        let body: str = render_healthz_json(st.service_name, st.lc)
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 200, 1, "healthz")
        let next_st: BackendState = update_state(st, st.lc, st.pool, st.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 200, content_type: "application/json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    if str_eq(req.method, "GET") && str_eq(req.path, "/readyz") {
        let ready: bool = is_ready(st.lc) && st.pool.healthy
        let code: i64 = if ready { 200 } else { 503 }
        let body: str = render_readyz_json(st.service_name, st.lc, st.pool)
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, code, 1, "readyz")
        let next_5xx: i64 = if code >= 500 { st.total_5xx + 1 } else { st.total_5xx }
        let next_st: BackendState = update_state(st, st.lc, st.pool, st.limiter, st.veil, seq, next_5xx, st.auth_denied)
        return HttpResponse { status: code, content_type: "application/json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    if str_eq(req.method, "GET") && str_eq(req.path, "/metrics") {
        let body: str = render_prometheus_metrics(st.lc, st.pool, st.total_5xx, st.auth_denied, st.limiter.total_limited, st.veil.leases_verified, st.veil.canary_alerts)
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 200, 1, "metrics")
        let next_st: BackendState = update_state(st, st.lc, st.pool, st.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 200, content_type: "text/plain; version=0.0.4", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    if str_eq(req.method, "OPTIONS") {
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 204, 0, "cors_preflight")
        let next_st: BackendState = update_state(st, st.lc, st.pool, st.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 204, content_type: "text/plain", trace_id: trace_id, retry_after_s: 0, body: "", access_log: log, state: next_st }
    }

    if str_eq(req.method, "GET") && str_eq(strip_query(req.path), "/openapi.json") {
        let body: str = render_openapi_spec(st.service_name)
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 200, 1, "openapi_json")
        let next_st: BackendState = update_state(st, st.lc, st.pool, st.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 200, content_type: "application/json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    if str_eq(req.method, "GET") && str_eq(strip_query(req.path), "/docs") {
        let body: str = render_docs_html(st.service_name)
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 200, 1, "docs_html")
        let next_st: BackendState = update_state(st, st.lc, st.pool, st.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 200, content_type: "text/html; charset=utf-8", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    // 1. Per-IP Rate Limiter gate
    let rl: RateLimitResult = check_rate_limit(st.limiter, req.client_ip, now_s)
    if !rl.allowed {
        let body: str = problem_json(429, "Too Many Requests", "rate_limit_exceeded", trace_id)
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 429, 1, "rate_limit_exceeded")
        let next_st: BackendState = update_state(st, st.lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 429, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: rl.retry_after_s, body: body, access_log: log, state: next_st }
    }

    // 2. Lifecycle admission gate (503 during drain, 429 on overload)
    let admit: AdmitResult = begin_request(st.lc)
    if !admit.accepted {
        let body: str = problem_json(admit.status_code, status_reason(admit.status_code), admit.reason, trace_id)
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, admit.status_code, 1, admit.reason)
        let next_5xx: i64 = if admit.status_code >= 500 { st.total_5xx + 1 } else { st.total_5xx }
        let next_st: BackendState = update_state(st, admit.lifecycle, st.pool, rl.limiter, st.veil, seq, next_5xx, st.auth_denied)
        return HttpResponse { status: admit.status_code, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    // 3. JWT/OIDC + Veil Ephemeral Lease protected route: POST /api/v1/secure/query
    if str_eq(req.method, "POST") && str_eq(req.path, "/api/v1/secure/query") {
        let auth_dec: AuthDecision = verify_bearer_header(st.auth, req.auth_header, now_s)
        if !auth_dec.ok {
            let done_lc: Lifecycle = finish_request(admit.lifecycle)
            let body: str = problem_json(auth_dec.status_code, status_reason(auth_dec.status_code), auth_dec.reason, trace_id)
            let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, auth_dec.status_code, 1, auth_dec.reason)
            let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied + 1)
            return HttpResponse { status: auth_dec.status_code, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
        }
        if !sql_is_safe_parameterized(req.body) {
            let done_lc: Lifecycle = finish_request(admit.lifecycle)
            let body: str = problem_json(400, "Bad Request", "rejected_unsafe_sql_query", trace_id)
            let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 400, 2, req.body)
            let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
            return HttpResponse { status: 400, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
        }
        // Mint & consume single-use Veil ephemeral DB lease for this request (zero .env)
        let nonce_hex: str = str_slice(crypto_bytes_to_hex(crypto_blake2b(str_concat(trace_id, i64_to_str(seq)))), 0, 24)
        let lease: SecretLease = issue_ephemeral_lease(
            st.veil,
            str_concat("lease-", i64_to_str(seq)),
            "prod_pg_db",
            nonce_hex,
            now_s + 60,
            secret("postgres://ephemeral_svc@db.internal:5432/app?sslmode=require"),
        )
        let lease_res: LeaseVerifyOutcome = consume_ephemeral_lease(st.veil, lease, now_s)
        if !lease_res.accepted {
            let done_lc: Lifecycle = finish_request(admit.lifecycle)
            let body: str = problem_json(403, "Forbidden", lease_res.reason, trace_id)
            let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 403, 2, lease_res.reason)
            let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, lease_res.broker, seq, st.total_5xx, st.auth_denied + 1)
            return HttpResponse { status: 403, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
        }
        let chk: CheckoutResult = checkout_conn(st.pool)
        if !chk.ok {
            let done_lc: Lifecycle = finish_request(admit.lifecycle)
            let body: str = problem_json(503, "Service Unavailable", chk.error, trace_id)
            let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 503, 2, chk.error)
            let next_st: BackendState = update_state(st, done_lc, chk.pool, rl.limiter, lease_res.broker, seq, st.total_5xx + 1, st.auth_denied)
            return HttpResponse { status: 503, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
        }
        let rel_pool: DbPool = release_conn(chk.pool)
        let done_lc: Lifecycle = finish_request(admit.lifecycle)
        let body: str = str_concat(
            "{\"ok\":true,\"subject\":\"",
            str_concat(
                auth_dec.subject,
                str_concat(
                    "\",\"veil_lease_verified\":true,\"conn_id\":",
                    str_concat(i64_to_str(chk.conn_id), "}"),
                ),
            ),
        )
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 200, 3, "secure_query_ok")
        let next_st: BackendState = update_state(st, done_lc, rel_pool, rl.limiter, lease_res.broker, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 200, content_type: "application/json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    // 4. Parameterized DB-backed API route: POST /api/v1/query
    if str_eq(req.method, "POST") && str_eq(req.path, "/api/v1/query") {
        if !sql_is_safe_parameterized(req.body) {
            let done_lc: Lifecycle = finish_request(admit.lifecycle)
            let body: str = problem_json(400, "Bad Request", "rejected_unsafe_sql_query", trace_id)
            let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 400, 2, req.body)
            let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
            return HttpResponse { status: 400, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
        }
        let chk: CheckoutResult = checkout_conn(st.pool)
        if !chk.ok {
            let done_lc: Lifecycle = finish_request(admit.lifecycle)
            let body: str = problem_json(503, "Service Unavailable", chk.error, trace_id)
            let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 503, 2, chk.error)
            let next_st: BackendState = update_state(st, done_lc, chk.pool, rl.limiter, st.veil, seq, st.total_5xx + 1, st.auth_denied)
            return HttpResponse { status: 503, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
        }
        let rel_pool: DbPool = release_conn(chk.pool)
        let done_lc: Lifecycle = finish_request(admit.lifecycle)
        let body: str = str_concat("{\"ok\":true,\"conn_id\":", str_concat(i64_to_str(chk.conn_id), str_concat(",\"schema_checksum\":\"", str_concat(rel_pool.schema_checksum, "\"}"))))
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 200, 3, "query_ok")
        let next_st: BackendState = update_state(st, done_lc, rel_pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 200, content_type: "application/json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    // 5. Typed DTO + #[derive(Json, OpenApi, Validate)] + atomic tx: POST /api/v1/items
    if str_eq(req.method, "POST") && str_eq(strip_query(req.path), "/api/v1/items") {
        match CreateItemInput_from_json(req.body) {
            Err(parse_err) => {
                let done_lc: Lifecycle = finish_request(admit.lifecycle)
                let body: str = problem_json(400, "Bad Request", parse_err, trace_id)
                let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 400, 1, "invalid_json")
                let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
                return HttpResponse { status: 400, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
            },
            Ok(inp) => {
                match CreateItemInput_validate(inp) {
                    Err(val_err) => {
                        let done_lc: Lifecycle = finish_request(admit.lifecycle)
                        let body: str = problem_json(422, "Unprocessable Entity", val_err, trace_id)
                        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 422, 1, "validation_failed")
                        let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
                        return HttpResponse { status: 422, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
                    },
                    Ok(_) => {
                        let tx0: TxState = tx_begin(st.pool)
                        let tx1: TxState = tx_exec(tx0, "INSERT INTO items (name, price) VALUES ($1, $2)")
                        let tx2: TxState = tx_commit(tx1)
                        let done_lc: Lifecycle = finish_request(admit.lifecycle)
                        if !tx2.committed {
                            let body: str = problem_json(503, "Service Unavailable", tx2.error, trace_id)
                            let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 503, 2, tx2.error)
                            let next_st: BackendState = update_state(st, done_lc, tx2.pool, rl.limiter, st.veil, seq, st.total_5xx + 1, st.auth_denied)
                            return HttpResponse { status: 503, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
                        }
                        let rec: ItemRecord = ItemRecord { id: seq, name: inp.name, price: inp.price }
                        let body: str = ItemRecord_to_json(rec)
                        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 201, 2, "item_created")
                        let next_st: BackendState = update_state(st, done_lc, tx2.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
                        return HttpResponse { status: 201, content_type: "application/json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
                    },
                }
            },
        }
    }

    // 6. Typed path param + QueryBuilder route: GET /api/v1/items/:id
    if str_eq(req.method, "GET") {
        match match_path_param(req.path, "/api/v1/items/") {
            Some(item_id) => {
                let done_lc: Lifecycle = finish_request(admit.lifecycle)
                let q0: res[QuerySpec, str] = qb_select("items", "id, name, price")
                let sql_preview: str = match q0 {
                    Ok(qs) => match qb_where_eq(qs, "id") {
                        Ok(qw) => qb_build(qb_limit(qw, 1)),
                        Err(_) => "",
                    },
                    Err(_) => "",
                }
                let fmt_q: str = match query_param(req.path, "format") {
                    Some(v) => v,
                    None => "json",
                }
                let body: str = str_concat("{\"id\":\"", str_concat(item_id, str_concat("\",\"format\":\"", str_concat(fmt_q, str_concat("\",\"sql\":\"", str_concat(sql_preview, "\"}"))))))
                let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 200, 1, "item_get")
                let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
                return HttpResponse { status: 200, content_type: "application/json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
            },
            None => {},
        }
    }

    // 7. Server-Sent Events (SSE) endpoint: GET /api/v1/events
    if str_eq(req.method, "GET") && str_eq(strip_query(req.path), "/api/v1/events") {
        let done_lc: Lifecycle = finish_request(admit.lifecycle)
        let body: str = str_concat("id: ", str_concat(i64_to_str(seq), str_concat("\nevent: heartbeat\ndata: {\"service\":\"", str_concat(st.service_name, "\",\"status\":\"ok\"}\n\n"))))
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 200, 1, "sse_stream")
        let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 200, content_type: "text/event-stream", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    // 8. WebSocket Upgrade handshake endpoint: GET /api/v1/ws
    if str_eq(req.method, "GET") && str_eq(strip_query(req.path), "/api/v1/ws") {
        let done_lc: Lifecycle = finish_request(admit.lifecycle)
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 101, 1, "ws_upgrade")
        let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 101, content_type: "application/octet-stream", trace_id: trace_id, retry_after_s: 0, body: "", access_log: log, state: next_st }
    }

    // Default 404 RFC 9457 Problem+JSON
    let done_lc: Lifecycle = finish_request(admit.lifecycle)
    let body: str = problem_json(404, "Not Found", "route_not_found", trace_id)
    let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 404, 1, "not_found")
    let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
    return HttpResponse { status: 404, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
}
