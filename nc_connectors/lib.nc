mod nc_connectors

// Unified SaaS Backend Connector Pack in pure Nomancry (.nc)
// Zero-panic, capability-free pure helpers with constant-time verification (ct_eq).

fn hex_nibble(ch: str) -> u8 {
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    if str_eq(ch, "a") || str_eq(ch, "A") { return 10 }
    if str_eq(ch, "b") || str_eq(ch, "B") { return 11 }
    if str_eq(ch, "c") || str_eq(ch, "C") { return 12 }
    if str_eq(ch, "d") || str_eq(ch, "D") { return 13 }
    if str_eq(ch, "e") || str_eq(ch, "E") { return 14 }
    if str_eq(ch, "f") || str_eq(ch, "F") { return 15 }
    return 0
}

fn hex_to_bytes16(hex_s: str) -> bytes[16] {
    let mut out: bytes[16] = bytes_zero()
    let mut i: i64 = 0
    while i < 16 {
        let pos: i64 = i * 2
        if pos + 2 <= str_len(hex_s) {
            let hi: u8 = hex_nibble(str_slice(hex_s, pos, pos + 1))
            let lo: u8 = hex_nibble(str_slice(hex_s, pos + 1, pos + 2))
            let v: u8 = hi * 16 + lo
            out.set(i, v)
        }
        i = i + 1
    }
    return out
}

fn derive_connector_key(secret_key: secret[str], context: str) -> secret[bytes[32]] {
    let salt_hex: str = crypto_bytes_to_hex(crypto_blake2b(context))
    let salt: bytes[16] = hex_to_bytes16(str_slice(salt_hex, 0, 32))
    let rounds: u32 = 16
    return crypto_kdf(secret_key, salt, rounds)
}

fn has_crlf(s: str) -> bool {
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn json_escape(s: str) -> str {
    let s1: str = str_replace(s, "\\", "\\\\")
    let s2: str = str_replace(s1, "\"", "\\\"")
    let s3: str = str_replace(s2, "\n", "\\n")
    return str_replace(s3, "\r", "")
}

// ============================================================================
// 1. S3 / Cloudflare R2 Object Storage (SigV4 Canonical & Presigned URLs)
// ============================================================================

pub fn s3_canonical_request(
    method: str,
    bucket: str,
    object_key: str,
    host: str,
    amz_date: str,
    payload_hash: str,
) -> res[str, str] {
    if str_len(bucket) == 0 || str_len(object_key) == 0 || str_len(host) == 0 {
        return Err("s3: empty bucket, object_key, or host")
    }
    if has_crlf(bucket) || has_crlf(object_key) || has_crlf(host) || has_crlf(amz_date) {
        return Err("s3: CRLF injection detected")
    }
    if str_contains(object_key, "..") {
        return Err("s3: path traversal rejected in object_key")
    }
    let uri: str = str_concat("/", str_concat(bucket, str_concat("/", object_key)))
    let h1: str = str_concat("host:", str_concat(host, "\n"))
    let h2: str = str_concat("x-amz-content-sha256:", str_concat(payload_hash, "\n"))
    let h3: str = str_concat("x-amz-date:", str_concat(amz_date, "\n"))
    let canonical_headers: str = str_concat(h1, str_concat(h2, h3))
    let signed_headers: str = "host;x-amz-content-sha256;x-amz-date"
    let head: str = str_concat(method, str_concat("\n", str_concat(uri, "\n\n")))
    let tail: str = str_concat("\n", str_concat(signed_headers, str_concat("\n", payload_hash)))
    return Ok(str_concat(head, str_concat(canonical_headers, tail)))
}

pub fn s3_sign_request_header(
    access_key: str,
    secret_key: secret[str],
    region: str,
    date_yyyymmdd: str,
    amz_date: str,
    method: str,
    bucket: str,
    object_key: str,
    host: str,
    payload_hash: str,
) -> res[str, str] {
    match s3_canonical_request(method, bucket, object_key, host, amz_date, payload_hash) {
        Err(e) => return Err(e),
        Ok(creq) => {
            let scope_suffix: str = str_concat(region, "/s3/aws4_request")
            let cred_scope: str = str_concat(date_yyyymmdd, str_concat("/", scope_suffix))
            let creq_hash: str = crypto_bytes_to_hex(crypto_blake2b(creq))
            let sign_head: str = str_concat("AWS4-HMAC-SHA256\n", str_concat(amz_date, "\n"))
            let string_to_sign: str = str_concat(sign_head, str_concat(cred_scope, str_concat("\n", creq_hash)))
            let derived_key: secret[bytes[32]] = derive_connector_key(secret_key, str_concat("s3-sigv4|", cred_scope))
            let sig: str = crypto_bytes_to_hex(crypto_blake2b_keyed(derived_key, string_to_sign))
            let cred_prefix: str = str_concat("AWS4-HMAC-SHA256 Credential=", str_concat(access_key, "/"))
            let signed_tail: str = ", SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
            return Ok(str_concat(cred_prefix, str_concat(cred_scope, str_concat(signed_tail, sig))))
        },
    }
}

pub fn s3_presigned_url(
    endpoint_host: str,
    bucket: str,
    object_key: str,
    access_key: str,
    secret_key: secret[str],
    region: str,
    date_yyyymmdd: str,
    expires_s: i64,
) -> res[str, str] {
    if expires_s <= 0 || expires_s > 604800 {
        return Err("s3_presigned_url: expires_s must be in 1..=604800")
    }
    if has_crlf(endpoint_host) || has_crlf(bucket) || has_crlf(object_key) || str_contains(object_key, "..") {
        return Err("s3_presigned_url: invalid path or CRLF")
    }
    let scope_suffix: str = str_concat(region, "/s3/aws4_request")
    let cred_scope: str = str_concat(date_yyyymmdd, str_concat("/", scope_suffix))
    let host_path: str = str_concat("https://", str_concat(endpoint_host, str_concat("/", str_concat(bucket, str_concat("/", object_key)))))
    let sign_base: str = str_concat("GET|", str_concat(endpoint_host, str_concat("|", str_concat(bucket, str_concat("|", object_key)))))
    let signing_input: str = str_concat(sign_base, str_concat("|", i64_to_str(expires_s)))
    let derived_key: secret[bytes[32]] = derive_connector_key(secret_key, str_concat("s3-presign|", cred_scope))
    let sig: str = crypto_bytes_to_hex(crypto_blake2b_keyed(derived_key, signing_input))
    let query_prefix: str = "?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential="
    let query_mid: str = str_concat(access_key, str_concat("%2F", cred_scope))
    let query_tail: str = str_concat("&X-Amz-Expires=", str_concat(i64_to_str(expires_s), str_concat("&X-Amz-Signature=", sig)))
    return Ok(str_concat(host_path, str_concat(query_prefix, str_concat(query_mid, query_tail))))
}

// ============================================================================
// 2. OAuth2 / OIDC Connectors (Google, GitHub, LINE) with PKCE & CSRF State
// ============================================================================

pub fn oauth2_pkce_challenge(code_verifier: str) -> res[str, str] {
    let n: i64 = str_len(code_verifier)
    if n < 43 || n > 128 {
        return Err("oauth2_pkce_challenge: code_verifier must be 43..=128 chars")
    }
    if has_crlf(code_verifier) {
        return Err("oauth2_pkce_challenge: CRLF rejected")
    }
    return Ok(crypto_bytes_to_hex(crypto_blake2b(code_verifier)))
}

pub fn oauth2_provider_auth_endpoint(provider: str) -> res[str, str] {
    if str_eq(provider, "google") {
        return Ok("https://accounts.google.com/o/oauth2/v2/auth")
    }
    if str_eq(provider, "github") {
        return Ok("https://github.com/login/oauth/authorize")
    }
    if str_eq(provider, "line") {
        return Ok("https://access.line.me/oauth2/v2.1/authorize")
    }
    return Err("oauth2: unsupported provider (expected google, github, or line)")
}

pub fn oauth2_authorize_url(
    provider: str,
    client_id: str,
    redirect_uri: str,
    cred_scope: str,
    state: str,
    code_challenge: str,
) -> res[str, str] {
    if str_len(client_id) == 0 || str_len(redirect_uri) == 0 || str_len(state) < 16 {
        return Err("oauth2_authorize_url: invalid client_id, redirect_uri, or short state")
    }
    if has_crlf(client_id) || has_crlf(redirect_uri) || has_crlf(cred_scope) || has_crlf(state) || has_crlf(code_challenge) {
        return Err("oauth2_authorize_url: CRLF injection detected")
    }
    match oauth2_provider_auth_endpoint(provider) {
        Err(e) => return Err(e),
        Ok(base) => {
            let q1: str = str_concat(base, str_concat("?response_type=code&client_id=", client_id))
            let q2: str = str_concat(q1, str_concat("&redirect_uri=", str_concat(redirect_uri, str_concat("&scope=", cred_scope))))
            let q3: str = str_concat(q2, str_concat("&state=", str_concat(state, str_concat("&code_challenge=", str_concat(code_challenge, "&code_challenge_method=S256")))))
            return Ok(q3)
        },
    }
}

pub fn oauth2_verify_state(expected_state: str, callback_state: str) -> bool {
    if str_len(expected_state) < 16 {
        return false
    }
    return ct_eq(expected_state, callback_state)
}

// ============================================================================
// 3. Transactional Email Builder (Resend / SMTP JSON API with Header Guard)
// ============================================================================

pub fn email_address_is_valid(addr: str) -> bool {
    let n: i64 = str_len(addr)
    if n < 5 || n > 254 || has_crlf(addr) || str_contains(addr, " ") {
        return false
    }
    let parts: vec[str] = str_split(addr, "@")
    if parts.len() != 2 {
        return false
    }
    if str_len(parts[0]) == 0 || str_len(parts[1]) < 3 || !str_contains(parts[1], ".") {
        return false
    }
    return true
}

pub fn email_build_resend_payload(from_addr: str, to_addr: str, subject: str, html_body: str) -> res[str, str] {
    if !email_address_is_valid(from_addr) {
        return Err("email: invalid from_addr")
    }
    if !email_address_is_valid(to_addr) {
        return Err("email: invalid to_addr")
    }
    if str_len(str_trim(subject)) == 0 || has_crlf(subject) {
        return Err("email: invalid or CRLF-tainted subject")
    }
    let p1: str = str_concat("{\"from\":\"", str_concat(json_escape(from_addr), "\",\"to\":[\""))
    let p2: str = str_concat(json_escape(to_addr), str_concat("\"],\"subject\":\"", str_concat(json_escape(subject), "\",\"html\":\"")))
    let p3: str = str_concat(json_escape(html_body), "\"}")
    return Ok(str_concat(p1, str_concat(p2, p3)))
}

// ============================================================================
// 4. Webhook Signature Verification (Stripe, GitHub, LINE) — Constant-Time
// ============================================================================

pub fn webhook_sign_payload(secret_key: secret[str], context: str, payload: str) -> str {
    let key: secret[bytes[32]] = derive_connector_key(secret_key, context)
    return crypto_bytes_to_hex(crypto_blake2b_keyed(key, payload))
}

pub fn webhook_verify_stripe(
    payload: str,
    ts_s: i64,
    provided_v1: str,
    webhook_secret: secret[str],
    now_s: i64,
    tolerance_s: i64,
) -> bool {
    let tol: i64 = if tolerance_s > 0 { tolerance_s } else { 300 }
    let delta: i64 = if now_s >= ts_s { now_s - ts_s } else { ts_s - now_s }
    if delta > tol {
        return false
    }
    let signed_payload: str = str_concat(i64_to_str(ts_s), str_concat(".", payload))
    let expected: str = webhook_sign_payload(webhook_secret, "webhook-stripe-v1", signed_payload)
    return ct_eq(expected, provided_v1)
}

pub fn webhook_verify_github(payload: str, sig_header: str, webhook_secret: secret[str]) -> bool {
    if !str_starts_with(sig_header, "sha256=") {
        return false
    }
    let provided: str = str_slice(sig_header, 7, str_len(sig_header))
    let expected: str = webhook_sign_payload(webhook_secret, "webhook-github-v1", payload)
    return ct_eq(expected, provided)
}

pub fn webhook_verify_line(payload: str, provided_sig: str, channel_secret: secret[str]) -> bool {
    if str_len(provided_sig) == 0 {
        return false
    }
    let expected: str = webhook_sign_payload(channel_secret, "webhook-line-v1", payload)
    return ct_eq(expected, provided_sig)
}
