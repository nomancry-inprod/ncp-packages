# `worker_scheduler`

Pure 0-capability (`uses []`, `[policy] allow = []`) Nomancry package mirroring the admission-control, backpressure, load-shedding, deadline-propagation, and graceful-drain contract of `runtime/nc_scheduler.h`.

## Status Codes

| `.nc` variant | C99 enum (`runtime/nc_scheduler.h`) | Value |
| --- | --- | --- |
| `SchedStatus::Ok` | `NC_SCHED_OK` | `0` |
| `SchedStatus::Full` | `NC_SCHED_FULL` | `1` |
| `SchedStatus::Shutdown` | `NC_SCHED_SHUTDOWN` | `2` |
| `SchedStatus::Expired` | `NC_SCHED_EXPIRED` | `3` |

## Compiler Builtin Wiring Note

To expose the native C99 thread-pool runtime directly to `.nc` code (beyond the pure admission-control wrapper in `lib.nc`), wire these builtins in `src/checker.rs` and `src/codegen_c.rs`:
- `sched_new(num_workers: i64, max_queue: i64) -> i64`
- `sched_submit(handle: i64, fn_ptr, arg, deadline_ms: i64) -> i64`
- `sched_drain(handle: i64, timeout_ms: i64) -> i64`
- `sched_shutdown(handle: i64) -> i64`
- `sched_shutdown_now(handle: i64) -> i64`
- `sched_destroy(handle: i64)`
- `sched_stats(handle: i64) -> SchedulerStats`

## API

- `default_config(num_workers: i64, max_queue: i64) -> SchedulerConfig`
- `scheduler_new(cfg: SchedulerConfig) -> SchedulerState`
- `submit_decision(state: SchedulerState, deadline_ms: i64, now_ms: i64, parent_cancelled: bool) -> SubmitResult`
- `begin_shutdown(state: SchedulerState, immediate: bool) -> SchedulerState`
- `min_deadline(parent_ms: i64, child_ms: i64) -> i64`
- `status_code(status: SchedStatus) -> i64`

## Capabilities

Zero-capability pure package (`allow = []`, all public functions `uses []`).
