# db_migrate

Zero-capability (`allow = []`) pure-Nomancry package providing versioned SQL migration filename parsing, monotonic version validation, SHA-256 checksum drift verification, and deterministic plan step formatting. Pairs with the strict ISO C99 transactional executor in `runtime/nc_migrate.h`.

## Capabilities (`nc.toml`)

```toml
[policy]
allow = []
```

All functions in this package are **pure** (`uses []`) and require zero capabilities.

## Companion C99 Runtime (`runtime/nc_migrate.h`)

- **Parser**: `nc_mig_parse_filename` parses `V<digits>__<description>.sql` (with optional path prefix), rejecting malformed names, zero/overflowing versions, and unsafe description characters.
- **SHA-256 & Drift Detection**: self-contained FIPS 180-4 SHA-256 (`nc_mig_sha256_hex`) and constant-time ledger verifier (`nc_mig_verify_ledger`, returning `NC_MIG_ERR_CHECKSUM_MISMATCH` if an already-applied migration was edited).
- **Planner**: deterministic `nc_mig_plan_up` (ascending) and `nc_mig_plan_down` (descending) with `target_version` support and idempotent re-run (`count == 0`).
- **Executor**: callback-driven transactional runner (`begin_tx`, `exec_sql`, `record_applied`, `commit_tx`, `rollback_tx`) supporting single-tx, per-migration-tx, and `dry_run` modes.

## API (`lib.nc`)

- **Types**:
  - `ParsedMigration { ok, version, description, err }`
  - `ChecksumStatus { ok, version, drift, err }`
- **Functions**:
  - `parse_migration_filename(filename: str) -> ParsedMigration`
  - `is_valid_migration_filename(filename: str) -> bool`
  - `is_strictly_monotonic(prev_version: i64, next_version: i64) -> bool`
  - `validate_checksum(version: i64, expected_hex: str, recorded_hex: str) -> ChecksumStatus`
  - `format_plan_step(version: i64, description: str, direction: str, dry_run: bool) -> str`

## Verification

```sh
# C99 runtime tests (ASan + UBSan)
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -I runtime tests/test_db_migrate.c -o /tmp/test_db_migrate
/tmp/test_db_migrate

# Nomancry package tests
cd packages/db_migrate
nc check
nc audit
nc test
```
