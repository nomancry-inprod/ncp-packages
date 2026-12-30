# `nc_async_std`

Pure zero-capability structured concurrency and cancellation-token helpers for Nomancry.

## API

- Cancellation token creation and hierarchy (`async_cancel_token_child`, renamed to avoid colliding with runtime builtin `nc_stdlib_cancel_token_child`)
- Task groups, deadlines, retry/backoff, and deterministic async state machines

## Capabilities

Zero-capability pure package (`allow = []`, all public functions `uses []`).

## Tests

```sh
nc test --no-manifest packages/nc_async_std/tests/async_std_test.nc
```
