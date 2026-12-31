# nc_backend_kit

Production backend starter kit for Nomancry (`v0.0.44`), combining:

- **Lifecycle & Graceful Shutdown (`src/lifecycle.nc`)**: `STARTING -> READY -> DRAINING -> STOPPED` state machine with in-flight request tracking, overload backpressure (`429`), and drain rejection (`503`).
- **Database Pool, SQLi Guard & Migrations (`src/db.nc`)**: Bounded connection checkout/release pool, fail-closed parameterized SQL guard, and idempotent BLAKE2b hash-chained migration ledger.
- **Observability (`src/observability.nc`)**: Structured JSONL access logging with automatic credential redaction, W3C-style trace IDs, `/healthz` + `/readyz` JSON probes, and Prometheus `/metrics` exposition.
- **HTTP/1.1 Router (`src/router.nc`)**: Security headers (`HSTS`, `nosniff`, `DENY`, `CSP`), RFC 9457 `application/problem+json` errors, and strict `[policy]` capability isolation.

## API

- `src/lifecycle.nc`: service lifecycle state machine, in-flight counter, overload and drain guards
- `src/db.nc`, `src/pg_adapter.nc`: bounded pool, parameterized SQL guard, hash-chained migrations
- `src/auth_ratelimit.nc`, `src/veil_bridge.nc`: JWT/OIDC auth, per-IP rate limiting, ephemeral secret leases and canaries (via `ncp-vault` / `veil_bridge`)
- `src/router.nc`, `src/server.nc`, `src/observability.nc`: HTTP/1.1 request parser, security headers, RFC 9457 errors, `/healthz`, `/readyz`, `/metrics`

## Capabilities

- Allowed in `nc.toml`: `IO`, `Clock`, `CLI`, `Net.Listen`, `Crypto.Rng`, `FFI("pq")`
- Denied in `nc.toml`: `Proc`, `FS.Write`, `Env`

## Verification

```bash
nc check --manifest packages/nc_backend_kit/nc.toml
nc test --manifest packages/nc_backend_kit/nc.toml packages/nc_backend_kit/src/main.nc
nc audit --sarif packages/nc_backend_kit/src/main.nc
nc run --manifest packages/nc_backend_kit/nc.toml
```
