# stream_guard

Production Hardening Pack 1 (Pillars 1 & 3) implemented as a reusable Pure Nomancry package:

- **`src/sliding_window.nc`** (`uses []`): Cross-chunk sliding-window inspector for `stdio_jsonrpc`, `sse`, and `chunked_http` streams. Maintains a bounded overlap tail (`min(window_overlap, max_buffer_bytes)`) so secrets (e.g. `sk-live-...`, `ghp_...`, `AKIA...`) and prompt-injection phrases split mid-token across chunk boundaries are caught without unbounded memory growth. Enforces `max_frame_bytes` (`FRAME_TOO_LARGE`), `max_chunk_count` (`BACKPRESSURE_DROP`), and `min_bytes_per_tick` (`SLOWLORIS_TARPIT`).
- **`src/observe_mode.nc`** (`uses []`): Implements dry-run / audit-only mode (`OBSERVE`, `--observe`) alongside `ENFORCE`, emitting `WOULD_APPROVE` / `WOULD_BLOCK` / `WOULD_TARPIT` verdicts with summary impact counts, a preflight `doctor` check aligned with `nc doctor --ai` JSON output, and a 1-command MCP wrap config generator.
- **`src/main.nc`**: Runnable demo (`uses [IO]`) and unit test suite (`nc test`).

## Verification

```bash
NC=nc
$NC check --manifest nc.toml
$NC audit --manifest nc.toml
$NC test --manifest nc.toml
$NC run --manifest nc.toml
```

## API

- `src/sliding_window.nc`: cross-chunk sliding-window inspector for `stdio_jsonrpc`, `sse`, and `chunked_http` streams
- `src/observe_mode.nc`: `OBSERVE` / `ENFORCE` mode verdicts, preflight `doctor` check, and MCP wrap config generator

## Capabilities

Library modules (`sliding_window.nc`, `observe_mode.nc`) are pure (`uses []`); `src/main.nc` requires `[IO]` (`[policy] allow = ["IO"]`, denying `Proc`, `Net.*`, `FS.*`, `FFI`, `Env`).
