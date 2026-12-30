mod main
import lib

@test
fn test_s3_sigv4_and_presigned_url() {
    let sk: secret[str] = secret("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    match s3_sign_request_header("AKIAEXAMPLE", sk, "ap-southeast-1", "20261229", "20261229T060000Z", "PUT", "uploads", "invoices/2026.pdf", "r2.nomancry.dev", "UNSIGNED-PAYLOAD") {
        Ok(hdr) => {
            assert(str_starts_with(hdr, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261229/ap-southeast-1/s3/aws4_request"))
            assert(str_contains(hdr, "Signature="))
        },
        Err(e) => assert(false),
    }

    match s3_presigned_url("r2.nomancry.dev", "uploads", "invoices/2026.pdf", "AKIAEXAMPLE", sk, "ap-southeast-1", "20261229", 900) {
        Ok(url) => {
            assert(str_starts_with(url, "https://r2.nomancry.dev/uploads/invoices/2026.pdf?"))
            assert(str_contains(url, "X-Amz-Expires=900"))
        },
        Err(_) => assert(false),
    }

    // Path traversal blocked
    match s3_presigned_url("r2.nomancry.dev", "uploads", "../etc/passwd", "AKIAEXAMPLE", sk, "ap-southeast-1", "20261229", 900) {
        Ok(_) => assert(false),
        Err(e) => assert(str_contains(e, "invalid path")),
    }
}

@test
fn test_oauth2_google_github_line_pkce_and_state() {
    let verifier: str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk12345"
    let challenge: str = match oauth2_pkce_challenge(verifier) {
        Ok(c) => c,
        Err(_) => "",
    }
    assert(str_len(challenge) == 64)

    match oauth2_authorize_url("line", "line-client-1", "https://app.example.com/cb", "profile openid", "state-token-0123456789", challenge) {
        Ok(u) => {
            assert(str_starts_with(u, "https://access.line.me/oauth2/v2.1/authorize?"))
            assert(str_contains(u, "code_challenge_method=S256"))
        },
        Err(_) => assert(false),
    }

    assert(oauth2_verify_state("state-token-0123456789", "state-token-0123456789"))
    assert(!oauth2_verify_state("state-token-0123456789", "state-token-9999999999"))
}

@test
fn test_transactional_email_builder_and_crlf_guard() {
    match email_build_resend_payload("noreply@nomancry.dev", "user@example.com", "Welcome to NC", "<h1>Hello</h1>") {
        Ok(json) => {
            assert(str_contains(json, "\"from\":\"noreply@nomancry.dev\""))
            assert(str_contains(json, "\"subject\":\"Welcome to NC\""))
        },
        Err(_) => assert(false),
    }

    // CRLF header injection in subject blocked
    match email_build_resend_payload("noreply@nomancry.dev", "user@example.com", "Hi\r\nBcc: evil@attacker.com", "<p>x</p>") {
        Ok(_) => assert(false),
        Err(e) => assert(str_contains(e, "CRLF")),
    }
}

@test
fn test_webhook_stripe_github_line_constant_time() {
    let sk: secret[str] = secret("whsec_test_secret_key")
    let payload: str = "{\"event\":\"payment.succeeded\",\"amount\":1000}"

    // Stripe valid + replay window rejection
    let stripe_sig: str = webhook_sign_payload(sk, "webhook-stripe-v1", str_concat("1700000100.", payload))
    assert(webhook_verify_stripe(payload, 1700000100, stripe_sig, sk, 1700000200, 300))
    assert(!webhook_verify_stripe(payload, 1700000100, stripe_sig, sk, 1700001000, 300))
    assert(!webhook_verify_stripe(payload, 1700000100, "bad-sig", sk, 1700000200, 300))

    // GitHub
    let gh_sig: str = str_concat("sha256=", webhook_sign_payload(sk, "webhook-github-v1", payload))
    assert(webhook_verify_github(payload, gh_sig, sk))
    assert(!webhook_verify_github(payload, "sha1=deadbeef", sk))

    // LINE
    let line_sig: str = webhook_sign_payload(sk, "webhook-line-v1", payload)
    assert(webhook_verify_line(payload, line_sig, sk))
    assert(!webhook_verify_line(payload, "forged", sk))
}
