# nc_connectors

Unified zero-dependency SaaS backend connectors in pure Nomancry (`.nc`):

- **S3 / Cloudflare R2**: AWS SigV4 canonical request & presigned URL builder
- **OAuth2 / OIDC (Google, GitHub, LINE)**: PKCE challenge derivation, authorize URL builder, constant-time CSRF `state` verification
- **Transactional Email (Resend / SMTP API)**: strict email validation, CRLF header injection defense, JSON payload builder
- **Webhook Verification (Stripe, GitHub, LINE)**: constant-time (`ct_eq`) keyed MAC verification + Stripe replay window enforcement

## API

- `s3_canonical_request`, `s3_sign_request_header`, `s3_presigned_url`
- `oauth2_pkce_challenge`, `oauth2_provider_auth_endpoint`, `oauth2_authorize_url`, `oauth2_verify_state`
- `email_address_is_valid`, `email_build_resend_payload`
- `webhook_sign_payload`, `webhook_verify_stripe`, `webhook_verify_github`, `webhook_verify_line`

## Capabilities

None (`allow = []`). All functions are pure and use constant-time `ct_eq` for secret comparisons.

## Tests

```sh
nc test packages/nc_connectors/test_nc_connectors.nc
```
