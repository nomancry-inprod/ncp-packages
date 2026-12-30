mod http_client

pub struct HttpClientResponse {
    status_code: i64,
    body: str,
    raw: str,
}

// Returns true if the string contains CR ('\r') or LF ('\n').
// Used to defend against HTTP header injection (CRLF injection).
pub fn has_crlf(s: str) -> bool {
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Builds a safe HTTP/1.1 GET request with `Connection: close`.
// Rejects empty host and any CR/LF characters in host, path, or bearer_token.
// An empty path defaults to "/". An empty bearer_token omits the Authorization header.
pub fn build_get_request(host: str, path: str, bearer_token: str) -> res[str, str] {
    if str_len(host) == 0 {
        return Err("build_get_request: empty host")
    }
    if has_crlf(host) {
        return Err("build_get_request: CRLF injection detected in host")
    }
    if has_crlf(path) {
        return Err("build_get_request: CRLF injection detected in path")
    }
    if has_crlf(bearer_token) {
        return Err("build_get_request: CRLF injection detected in bearer_token")
    }
    let mut target = path
    if str_len(target) == 0 {
        target = "/"
    }
    let req_line = str_concat(str_concat("GET ", target), " HTTP/1.1\r\n")
    let host_hdr = str_concat(str_concat("Host: ", host), "\r\n")
    let mut head = str_concat(req_line, host_hdr)
    if str_len(bearer_token) > 0 {
        let auth_hdr = str_concat(str_concat("Authorization: Bearer ", bearer_token), "\r\n")
        head = str_concat(head, auth_hdr)
    }
    return Ok(str_concat(head, "Connection: close\r\n\r\n"))
}

// Builds a safe HTTP/1.1 POST request with `Content-Type: application/json`,
// exact byte `Content-Length`, and `Connection: close`.
// Rejects empty host and any CR/LF characters in host, path, or bearer_token.
// An empty path defaults to "/". An empty bearer_token omits the Authorization header.
pub fn build_post_json_request(host: str, path: str, json_body: str, bearer_token: str) -> res[str, str] {
    if str_len(host) == 0 {
        return Err("build_post_json_request: empty host")
    }
    if has_crlf(host) {
        return Err("build_post_json_request: CRLF injection detected in host")
    }
    if has_crlf(path) {
        return Err("build_post_json_request: CRLF injection detected in path")
    }
    if has_crlf(bearer_token) {
        return Err("build_post_json_request: CRLF injection detected in bearer_token")
    }
    let mut target = path
    if str_len(target) == 0 {
        target = "/"
    }
    let req_line = str_concat(str_concat("POST ", target), " HTTP/1.1\r\n")
    let host_hdr = str_concat(str_concat("Host: ", host), "\r\n")
    let mut head = str_concat(req_line, host_hdr)
    if str_len(bearer_token) > 0 {
        let auth_hdr = str_concat(str_concat("Authorization: Bearer ", bearer_token), "\r\n")
        head = str_concat(head, auth_hdr)
    }
    let ct_hdr = "Content-Type: application/json\r\n"
    let cl_val = i64_to_str(str_len(json_body))
    let cl_hdr = str_concat(str_concat("Content-Length: ", cl_val), "\r\n")
    let conn_hdr = "Connection: close\r\n\r\n"
    let with_ct = str_concat(head, ct_hdr)
    let with_cl = str_concat(with_ct, cl_hdr)
    let with_end = str_concat(with_cl, conn_hdr)
    return Ok(str_concat(with_end, json_body))
}

fn digit_to_i64(ch: str) -> i64 {
    if str_eq(ch, "0") { return 0 }
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    return -1
}

// Parses the 3-digit HTTP status code from the response status line.
// Requires an HTTP/1.1 or HTTP/1.0 prefix followed by a space and exactly 3 ASCII digits.
pub fn parse_status_code(raw_resp: str) -> opt[i64] {
    if str_len(raw_resp) < 12 {
        return None
    }
    let lines = str_split(raw_resp, "\r\n")
    if lines.len() == 0 {
        return None
    }
    let status_line = lines[0]
    if !str_starts_with(status_line, "HTTP/1.1 ") && !str_starts_with(status_line, "HTTP/1.0 ") {
        return None
    }
    let parts = str_split(status_line, " ")
    if parts.len() < 2 {
        return None
    }
    let code_str = parts[1]
    if str_len(code_str) != 3 {
        return None
    }
    let d0 = digit_to_i64(str_slice(code_str, 0, 1))
    let d1 = digit_to_i64(str_slice(code_str, 1, 2))
    let d2 = digit_to_i64(str_slice(code_str, 2, 3))
    if d0 < 0 || d1 < 0 || d2 < 0 {
        return None
    }
    return Some((d0 * 100) + (d1 * 10) + d2)
}

// Extracts the response body after the first "\r\n\r\n" separator.
// Preserves any "\r\n\r\n" sequences appearing inside the body itself.
// Returns "" if the header/body separator is absent.
pub fn parse_response_body(raw_resp: str) -> str {
    let sep = "\r\n\r\n"
    let parts = str_split(raw_resp, sep)
    if parts.len() < 2 {
        return ""
    }
    let mut body = parts[1]
    let mut i = 2
    while i < parts.len() {
        body = str_concat(str_concat(body, sep), parts[i])
        i = i + 1
    }
    return body
}

// Parses a raw HTTP/1.x response into an HttpClientResponse struct.
// Returns None if the status line is missing or malformed.
pub fn parse_response(raw_resp: str) -> opt[HttpClientResponse] {
    match parse_status_code(raw_resp) {
        Some(code) => {
            let body = parse_response_body(raw_resp)
            return Some(HttpClientResponse {
                status_code: code,
                body: body,
                raw: raw_resp,
            })
        }
        None => {
            return None
        }
    }
}

fn ascii_char_lower(ch: str) -> str {
    if str_eq(ch, "A") { return "a" }
    if str_eq(ch, "B") { return "b" }
    if str_eq(ch, "C") { return "c" }
    if str_eq(ch, "D") { return "d" }
    if str_eq(ch, "E") { return "e" }
    if str_eq(ch, "F") { return "f" }
    if str_eq(ch, "G") { return "g" }
    if str_eq(ch, "H") { return "h" }
    if str_eq(ch, "I") { return "i" }
    if str_eq(ch, "J") { return "j" }
    if str_eq(ch, "K") { return "k" }
    if str_eq(ch, "L") { return "l" }
    if str_eq(ch, "M") { return "m" }
    if str_eq(ch, "N") { return "n" }
    if str_eq(ch, "O") { return "o" }
    if str_eq(ch, "P") { return "p" }
    if str_eq(ch, "Q") { return "q" }
    if str_eq(ch, "R") { return "r" }
    if str_eq(ch, "S") { return "s" }
    if str_eq(ch, "T") { return "t" }
    if str_eq(ch, "U") { return "u" }
    if str_eq(ch, "V") { return "v" }
    if str_eq(ch, "W") { return "w" }
    if str_eq(ch, "X") { return "x" }
    if str_eq(ch, "Y") { return "y" }
    if str_eq(ch, "Z") { return "z" }
    return ch
}

fn str_eq_ci(a: str, b: str) -> bool {
    let la = str_len(a)
    let lb = str_len(b)
    if la != lb {
        return false
    }
    let mut i = 0
    while i < la {
        let ca = ascii_char_lower(str_slice(a, i, i + 1))
        let cb = ascii_char_lower(str_slice(b, i, i + 1))
        if !str_eq(ca, cb) {
            return false
        }
        i = i + 1
    }
    return true
}

fn find_char_index(s: str, target: str) -> i64 {
    let n = str_len(s)
    let mut i = 0
    while i < n {
        if str_eq(str_slice(s, i, i + 1), target) {
            return i
        }
        i = i + 1
    }
    return -1
}

// Performs an ASCII case-insensitive lookup for a response header value.
// Returns the trimmed value for the first matching header line, or None.
pub fn parse_response_header(raw_resp: str, header_name: str) -> opt[str] {
    if str_len(header_name) == 0 {
        return None
    }
    let sep = "\r\n\r\n"
    let sections = str_split(raw_resp, sep)
    if sections.len() == 0 {
        return None
    }
    let lines = str_split(sections[0], "\r\n")
    if lines.len() < 2 {
        return None
    }
    let mut i = 1
    while i < lines.len() {
        let line = lines[i]
        let colon = find_char_index(line, ":")
        if colon > 0 {
            let name = str_trim(str_slice(line, 0, colon))
            if str_eq_ci(name, header_name) {
                let raw_val = str_slice(line, colon + 1, str_len(line))
                return Some(str_trim(raw_val))
            }
        }
        i = i + 1
    }
    return None
}


// --- Ergonomic Live HTTP Client (fetch-style with timeout & exponential retry) ---

pub fn http_is_retryable_status(status: i64) -> bool {
    return status == 429 || status == 502 || status == 503 || status == 504
}

pub fn http_backoff_ms(attempt: i64, base_ms: i64) -> i64 {
    let b: i64 = if base_ms > 0 { base_ms } else { 50 }
    let mut delay: i64 = b
    let mut i: i64 = 0
    while i < attempt && delay < 5000 {
        delay = delay * 2
        i = i + 1
    }
    if delay > 5000 {
        return 5000
    }
    return delay
}

pub fn http_send_raw(host: str, port: i64, raw_req: str, timeout_ms: i64) -> res[HttpClientResponse, str]
    uses [Net.Listen]
{
    if str_len(host) == 0 || port <= 0 || port > 65535 {
        return Err("http_send_raw: invalid host or port")
    }
    let to: i64 = if timeout_ms > 0 { timeout_ms } else { 3000 }
    let sock: i64 = tcp_connect_timeout(host, port, to)
    if sock < 0 {
        return Err("http_send_raw: tcp_connect_timeout failed")
    }
    let wr: res[i64, str] = tcp_write_all_timeout(sock, raw_req, to)
    match wr {
        Err(e) => {
            tcp_close(sock)
            return Err(str_concat("http_send_raw: write failed: ", e))
        },
        Ok(_) => {},
    }
    let rd: res[untrusted[str], str] = tcp_read_timeout(sock, 65536, to)
    tcp_close(sock)
    match rd {
        Err(e) => return Err(str_concat("http_send_raw: read failed: ", e)),
        Ok(raw_net) => {
            let raw_resp: str = trust(raw_net)
            match parse_response(raw_resp) {
                Some(resp) => return Ok(resp),
                None => return Err("http_send_raw: malformed HTTP response"),
            }
        },
    }
}

pub fn http_get_live(host: str, port: i64, path: str, bearer_token: str, timeout_ms: i64) -> res[HttpClientResponse, str]
    uses [Net.Listen]
{
    match build_get_request(host, path, bearer_token) {
        Err(e) => return Err(e),
        Ok(req) => return http_send_raw(host, port, req, timeout_ms),
    }
}

pub fn http_post_json_live(host: str, port: i64, path: str, json_body: str, bearer_token: str, timeout_ms: i64) -> res[HttpClientResponse, str]
    uses [Net.Listen]
{
    match build_post_json_request(host, path, json_body, bearer_token) {
        Err(e) => return Err(e),
        Ok(req) => return http_send_raw(host, port, req, timeout_ms),
    }
}

pub fn http_fetch_with_retry(
    host: str,
    port: i64,
    method: str,
    path: str,
    json_body: str,
    bearer_token: str,
    max_attempts: i64,
    timeout_ms: i64,
) -> res[HttpClientResponse, str]
    uses [Net.Listen]
{
    let limit: i64 = if max_attempts > 0 { max_attempts } else { 1 }
    let req_res: res[str, str] = if str_eq(method, "POST") {
        build_post_json_request(host, path, json_body, bearer_token)
    } else {
        build_get_request(host, path, bearer_token)
    }
    let mut raw_req: str = ""
    match req_res {
        Err(e) => return Err(e),
        Ok(r) => { raw_req = r },
    }
    let mut attempt: i64 = 0
    let mut last_err: str = "http_fetch_with_retry: no attempts executed"
    while attempt < limit {
        match http_send_raw(host, port, raw_req, timeout_ms) {
            Ok(resp) => {
                if !http_is_retryable_status(resp.status_code) || attempt + 1 >= limit {
                    return Ok(resp)
                }
                last_err = str_concat("retryable status ", i64_to_str(resp.status_code))
            },
            Err(e) => {
                last_err = e
            },
        }
        attempt = attempt + 1
    }
    return Err(last_err)
}
