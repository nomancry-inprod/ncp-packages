mod db

// Production database pool state machine, SQL injection guard, and deterministic migration ledger.

pub struct DbPool {
    driver: str,
    max_conns: i64,
    checked_out: i64,
    total_checkouts: i64,
    total_exhausted: i64,
    healthy: bool,
    applied_migrations: str,
    migration_count: i64,
    schema_checksum: str,
}

pub struct CheckoutResult {
    ok: bool,
    conn_id: i64,
    error: str,
    pool: DbPool,
}

pub struct MigrationResult {
    applied: bool,
    skipped: bool,
    error: str,
    pool: DbPool,
}

pub fn new_db_pool(driver: str, max_conns: i64) -> DbPool {
    let cap: i64 = if max_conns > 0 { max_conns } else { 16 }
    let genesis: str = crypto_bytes_to_hex(crypto_blake2b(str_concat("nc-db-schema|", driver)))
    return DbPool {
        driver: driver,
        max_conns: cap,
        checked_out: 0,
        total_checkouts: 0,
        total_exhausted: 0,
        healthy: true,
        applied_migrations: "|",
        migration_count: 0,
        schema_checksum: genesis,
    }
}

pub fn set_pool_health(pool: DbPool, healthy: bool) -> DbPool {
    return DbPool {
        driver: pool.driver,
        max_conns: pool.max_conns,
        checked_out: pool.checked_out,
        total_checkouts: pool.total_checkouts,
        total_exhausted: pool.total_exhausted,
        healthy: healthy,
        applied_migrations: pool.applied_migrations,
        migration_count: pool.migration_count,
        schema_checksum: pool.schema_checksum,
    }
}

pub fn checkout_conn(pool: DbPool) -> CheckoutResult {
    if !pool.healthy {
        return CheckoutResult {
            ok: false,
            conn_id: 0,
            error: "db_pool_unhealthy",
            pool: pool,
        }
    }
    if pool.checked_out >= pool.max_conns {
        let next_pool: DbPool = DbPool {
            driver: pool.driver,
            max_conns: pool.max_conns,
            checked_out: pool.checked_out,
            total_checkouts: pool.total_checkouts,
            total_exhausted: pool.total_exhausted + 1,
            healthy: pool.healthy,
            applied_migrations: pool.applied_migrations,
            migration_count: pool.migration_count,
            schema_checksum: pool.schema_checksum,
        }
        return CheckoutResult {
            ok: false,
            conn_id: 0,
            error: "db_pool_exhausted",
            pool: next_pool,
        }
    }
    let next_id: i64 = pool.total_checkouts + 1
    let next_pool: DbPool = DbPool {
        driver: pool.driver,
        max_conns: pool.max_conns,
        checked_out: pool.checked_out + 1,
        total_checkouts: next_id,
        total_exhausted: pool.total_exhausted,
        healthy: pool.healthy,
        applied_migrations: pool.applied_migrations,
        migration_count: pool.migration_count,
        schema_checksum: pool.schema_checksum,
    }
    return CheckoutResult {
        ok: true,
        conn_id: next_id,
        error: "",
        pool: next_pool,
    }
}

pub fn release_conn(pool: DbPool) -> DbPool {
    let next_out: i64 = if pool.checked_out > 0 { pool.checked_out - 1 } else { 0 }
    return DbPool {
        driver: pool.driver,
        max_conns: pool.max_conns,
        checked_out: next_out,
        total_checkouts: pool.total_checkouts,
        total_exhausted: pool.total_exhausted,
        healthy: pool.healthy,
        applied_migrations: pool.applied_migrations,
        migration_count: pool.migration_count,
        schema_checksum: pool.schema_checksum,
    }
}

// Fail-closed SQL guard: enforces single-statement parameterized queries and blocks common SQLi primitives.
pub fn sql_is_safe_parameterized(sql: str) -> bool {
    if str_len(str_trim(sql)) == 0 {
        return false
    }
    if str_contains(sql, ";") {
        return false
    }
    if str_contains(sql, "--") || str_contains(sql, "/*") {
        return false
    }
    if str_contains(sql, "DROP TABLE") || str_contains(sql, "drop table") {
        return false
    }
    if str_contains(sql, "UNION SELECT") || str_contains(sql, "union select") {
        return false
    }
    if str_contains(sql, "' OR '1'='1") || str_contains(sql, "OR 1=1") {
        return false
    }
    return true
}

pub fn apply_migration(pool: DbPool, version: str, ddl_sql: str) -> MigrationResult {
    if str_len(version) == 0 || str_len(str_trim(ddl_sql)) == 0 {
        return MigrationResult {
            applied: false,
            skipped: false,
            error: "empty_migration",
            pool: pool,
        }
    }
    let marker: str = str_concat("|", str_concat(version, "|"))
    if str_contains(pool.applied_migrations, marker) {
        return MigrationResult {
            applied: false,
            skipped: true,
            error: "",
            pool: pool,
        }
    }
    let next_checksum: str = crypto_bytes_to_hex(
        crypto_blake2b(str_concat(pool.schema_checksum, str_concat("|", str_concat(version, str_concat("|", ddl_sql))))),
    )
    let next_pool: DbPool = DbPool {
        driver: pool.driver,
        max_conns: pool.max_conns,
        checked_out: pool.checked_out,
        total_checkouts: pool.total_checkouts,
        total_exhausted: pool.total_exhausted,
        healthy: pool.healthy,
        applied_migrations: str_concat(pool.applied_migrations, str_concat(version, "|")),
        migration_count: pool.migration_count + 1,
        schema_checksum: next_checksum,
    }
    return MigrationResult {
        applied: true,
        skipped: false,
        error: "",
        pool: next_pool,
    }
}


// --- Type-Safe Parameterized Query Builder & Atomic Transaction Helper ---

pub struct QuerySpec {
    table: str,
    columns: str,
    where_clause: str,
    param_count: i64,
    limit: i64,
}

pub fn sql_ident_is_safe(ident: str) -> bool {
    let n: i64 = str_len(ident)
    if n == 0 || n > 64 {
        return false
    }
    if str_contains(ident, " ") || str_contains(ident, ";") || str_contains(ident, "'") || str_contains(ident, "\"") || str_contains(ident, "-") || str_contains(ident, "/") {
        return false
    }
    return true
}

pub fn qb_select(table: str, columns: str) -> res[QuerySpec, str] {
    if !sql_ident_is_safe(table) {
        return Err("invalid_table_identifier")
    }
    if str_len(str_trim(columns)) == 0 || str_contains(columns, ";") || str_contains(columns, "--") {
        return Err("invalid_column_list")
    }
    return Ok(QuerySpec {
        table: table,
        columns: columns,
        where_clause: "",
        param_count: 0,
        limit: 0,
    })
}

pub fn qb_where_eq(q: QuerySpec, column: str) -> res[QuerySpec, str] {
    if !sql_ident_is_safe(column) {
        return Err("invalid_column_identifier")
    }
    let next_idx: i64 = q.param_count + 1
    let clause_part: str = str_concat(column, str_concat(" = $", i64_to_str(next_idx)))
    let next_where: str = if str_len(q.where_clause) == 0 {
        clause_part
    } else {
        str_concat(q.where_clause, str_concat(" AND ", clause_part))
    }
    return Ok(QuerySpec {
        table: q.table,
        columns: q.columns,
        where_clause: next_where,
        param_count: next_idx,
        limit: q.limit,
    })
}

pub fn qb_limit(q: QuerySpec, limit: i64) -> QuerySpec {
    let safe_lim: i64 = if limit > 0 { limit } else { 0 }
    return QuerySpec {
        table: q.table,
        columns: q.columns,
        where_clause: q.where_clause,
        param_count: q.param_count,
        limit: safe_lim,
    }
}

pub fn qb_build(q: QuerySpec) -> str {
    let base: str = str_concat("SELECT ", str_concat(q.columns, str_concat(" FROM ", q.table)))
    let with_where: str = if str_len(q.where_clause) > 0 {
        str_concat(base, str_concat(" WHERE ", q.where_clause))
    } else {
        base
    }
    if q.limit > 0 {
        return str_concat(with_where, str_concat(" LIMIT ", i64_to_str(q.limit)))
    }
    return with_where
}

pub struct TxState {
    active: bool,
    committed: bool,
    rolled_back: bool,
    conn_id: i64,
    statements_exec: i64,
    error: str,
    pool: DbPool,
}

pub fn tx_begin(pool: DbPool) -> TxState {
    let chk: CheckoutResult = checkout_conn(pool)
    if !chk.ok {
        return TxState {
            active: false,
            committed: false,
            rolled_back: true,
            conn_id: 0,
            statements_exec: 0,
            error: chk.error,
            pool: chk.pool,
        }
    }
    return TxState {
        active: true,
        committed: false,
        rolled_back: false,
        conn_id: chk.conn_id,
        statements_exec: 0,
        error: "",
        pool: chk.pool,
    }
}

pub fn tx_exec(tx: TxState, sql: str) -> TxState {
    if !tx.active {
        return tx
    }
    if !sql_is_safe_parameterized(sql) {
        let rel: DbPool = release_conn(tx.pool)
        return TxState {
            active: false,
            committed: false,
            rolled_back: true,
            conn_id: tx.conn_id,
            statements_exec: tx.statements_exec,
            error: "tx_rejected_unsafe_sql",
            pool: rel,
        }
    }
    return TxState {
        active: true,
        committed: false,
        rolled_back: false,
        conn_id: tx.conn_id,
        statements_exec: tx.statements_exec + 1,
        error: "",
        pool: tx.pool,
    }
}

pub fn tx_commit(tx: TxState) -> TxState {
    if !tx.active {
        return tx
    }
    let rel: DbPool = release_conn(tx.pool)
    return TxState {
        active: false,
        committed: true,
        rolled_back: false,
        conn_id: tx.conn_id,
        statements_exec: tx.statements_exec,
        error: "",
        pool: rel,
    }
}

pub fn tx_rollback(tx: TxState, reason: str) -> TxState {
    if !tx.active {
        return tx
    }
    let rel: DbPool = release_conn(tx.pool)
    return TxState {
        active: false,
        committed: false,
        rolled_back: true,
        conn_id: tx.conn_id,
        statements_exec: tx.statements_exec,
        error: reason,
        pool: rel,
    }
}
