mod test_sqlite_e2e

// Live .nc -> SQLite 3 FFI E2E test (Phase A Item 3, Part 1).
//
// Exercises all 16 `extern fn nc_sqlite3_*` FFI bindings declared in
// packages/ffi_sqlite/lib.nc:
//   1. Check sqlite3_version_number() > 0
//   2. Open in-memory DB (":memory:") and verify handle != 0
//   3. CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, score INTEGER NOT NULL)
//   4. INSERT 3 parameterized rows using '?' placeholders + bind_int64 / bind_text
//      and verify bind == SQLITE_OK (0), step == SQLITE_DONE (101),
//      changes == 1, last_insert_rowid == expected id, finalize == SQLITE_OK (0)
//   5. Query back with parameterized SELECT statements and verify SQLITE_ROW (100)
//      row counts, column_count == 3, and actual returned column values via
//      column_int64 and column_text (plus statement reuse via nc_sqlite3_reset)
//   6. Verify errcode == SQLITE_OK (0) and errmsg returns a non-empty message on error
//   7. Close cleanly with nc_sqlite3_close(conn) and verify SQLITE_OK (0)
//
// Returns 0 on success, or a unique non-zero exit code on any failure.
//
// Design note:
//   packages/ffi_sqlite/lib.nc wraps handles in `linear struct SqliteConn` /
//   `linear struct SqliteStmt`, but Nomancry's linear move checker treats reading
//   `conn.handle` or `stmt.handle` as a move (E219_USE_AFTER_MOVE), preventing
//   callers from both using `.handle` and later calling `sqlite_close(conn)` /
//   `sqlite_finalize(stmt)`. Therefore this test invokes the exact same
//   `extern fn nc_sqlite3_*` symbols directly with `i64` handles.
//   See notes.md for the full list of missing helpers/bindings and CI commands.

extern fn nc_sqlite3_open(path: str) -> i64 uses [FFI("sqlite3")]
extern fn nc_sqlite3_close(conn: i64) -> i64 uses [FFI("sqlite3")]
extern fn nc_sqlite3_prepare(conn: i64, sql: str) -> i64 uses [FFI("sqlite3")]
extern fn nc_sqlite3_finalize(stmt: i64) -> i64 uses [FFI("sqlite3")]
extern fn nc_sqlite3_bind_int64(stmt: i64, index: i64, value: i64) -> i64 uses [FFI("sqlite3")]
extern fn nc_sqlite3_bind_text(stmt: i64, index: i64, value: str) -> i64 uses [FFI("sqlite3")]
extern fn nc_sqlite3_step(stmt: i64) -> i64 uses [FFI("sqlite3")]
extern fn nc_sqlite3_changes(conn: i64) -> i64 uses [FFI("sqlite3")]
extern fn nc_sqlite3_last_insert_rowid(conn: i64) -> i64 uses [FFI("sqlite3")]
extern fn nc_sqlite3_errcode(conn: i64) -> i64 uses [FFI("sqlite3")]
extern fn nc_sqlite3_errmsg(conn: i64) -> str uses [FFI("sqlite3")]
extern fn nc_sqlite3_column_count(stmt: i64) -> i64 uses [FFI("sqlite3")]
extern fn nc_sqlite3_column_int64(stmt: i64, index: i64) -> i64 uses [FFI("sqlite3")]
extern fn nc_sqlite3_column_text(stmt: i64, index: i64) -> str uses [FFI("sqlite3")]
extern fn nc_sqlite3_reset(stmt: i64) -> i64 uses [FFI("sqlite3")]
extern fn nc_sqlite3_version_number() -> i64 uses [FFI("sqlite3")]

fn exec_ddl(conn: i64, sql: str) -> i64
    uses [FFI("sqlite3")]
    pre conn != 0
{
    let stmt: i64 = nc_sqlite3_prepare(conn, sql)
    if stmt == 0 {
        return 1
    }
    let step_rc: i64 = nc_sqlite3_step(stmt)
    let fin_rc: i64 = nc_sqlite3_finalize(stmt)
    if step_rc != 101 {
        return 2
    }
    if fin_rc != 0 {
        return 3
    }
    return 0
}

fn insert_row(conn: i64, id: i64, name: str, score: i64) -> i64
    uses [FFI("sqlite3")]
    pre conn != 0
{
    let stmt: i64 = nc_sqlite3_prepare(conn, "INSERT INTO items (id, name, score) VALUES (?, ?, ?)")
    if stmt == 0 {
        return 10
    }
    let r1: i64 = nc_sqlite3_bind_int64(stmt, 1, id)
    let r2: i64 = nc_sqlite3_bind_text(stmt, 2, name)
    let r3: i64 = nc_sqlite3_bind_int64(stmt, 3, score)
    if r1 != 0 {
        let _fin_b1: i64 = nc_sqlite3_finalize(stmt)
        return 11
    }
    if r2 != 0 {
        let _fin_b2: i64 = nc_sqlite3_finalize(stmt)
        return 12
    }
    if r3 != 0 {
        let _fin_b3: i64 = nc_sqlite3_finalize(stmt)
        return 13
    }
    let step_rc: i64 = nc_sqlite3_step(stmt)
    let fin_rc: i64 = nc_sqlite3_finalize(stmt)
    if step_rc != 101 {
        return 14
    }
    if fin_rc != 0 {
        return 15
    }
    let changed: i64 = nc_sqlite3_changes(conn)
    if changed != 1 {
        return 16
    }
    let rowid: i64 = nc_sqlite3_last_insert_rowid(conn)
    if rowid != id {
        return 17
    }
    return 0
}

fn check_expected_row(stmt: i64, expected_id: i64, expected_name: str, expected_score: i64) -> i64
    uses [FFI("sqlite3")]
    pre stmt != 0
{
    let cols: i64 = nc_sqlite3_column_count(stmt)
    if cols != 3 {
        return 30
    }
    let got_id: i64 = nc_sqlite3_column_int64(stmt, 0)
    if got_id != expected_id {
        return 31
    }
    let got_name: str = nc_sqlite3_column_text(stmt, 1)
    if !str_eq(got_name, expected_name) {
        return 32
    }
    let got_score: i64 = nc_sqlite3_column_int64(stmt, 2)
    if got_score != expected_score {
        return 33
    }
    return 0
}

fn verify_filtered_query_and_reset(conn: i64) -> i64
    uses [FFI("sqlite3")]
    pre conn != 0
{
    let stmt: i64 = nc_sqlite3_prepare(conn, "SELECT id, name, score FROM items WHERE score >= ? ORDER BY id")
    if stmt == 0 {
        return 40
    }

    // First pass: score >= 20 -> rows (2, "beta", 20), (3, "gamma", 30).
    let br1: i64 = nc_sqlite3_bind_int64(stmt, 1, 20)
    if br1 != 0 {
        let _fin_b1: i64 = nc_sqlite3_finalize(stmt)
        return 41
    }
    let mut rows: i64 = 0
    let mut step_rc: i64 = nc_sqlite3_step(stmt)
    while step_rc == 100 {
        let mut row_rc: i64 = 0
        if rows == 0 {
            row_rc = check_expected_row(stmt, 2, "beta", 20)
        } else {
            if rows == 1 {
                row_rc = check_expected_row(stmt, 3, "gamma", 30)
            } else {
                row_rc = 42
            }
        }
        if row_rc != 0 {
            let _fin_r1: i64 = nc_sqlite3_finalize(stmt)
            return row_rc
        }
        rows = rows + 1
        step_rc = nc_sqlite3_step(stmt)
    }
    if step_rc != 101 {
        let _fin_s1: i64 = nc_sqlite3_finalize(stmt)
        return 43
    }
    if rows != 2 {
        let _fin_c1: i64 = nc_sqlite3_finalize(stmt)
        return 44
    }

    // Reset and re-bind: score >= 999 -> 0 rows.
    let reset_rc: i64 = nc_sqlite3_reset(stmt)
    if reset_rc != 0 {
        let _fin_rst: i64 = nc_sqlite3_finalize(stmt)
        return 45
    }
    let br2: i64 = nc_sqlite3_bind_int64(stmt, 1, 999)
    if br2 != 0 {
        let _fin_b2: i64 = nc_sqlite3_finalize(stmt)
        return 46
    }
    let step2_rc: i64 = nc_sqlite3_step(stmt)
    let fin_rc: i64 = nc_sqlite3_finalize(stmt)
    if step2_rc != 101 {
        return 47
    }
    if fin_rc != 0 {
        return 48
    }
    return 0
}

fn verify_all_rows(conn: i64) -> i64
    uses [FFI("sqlite3")]
    pre conn != 0
{
    let stmt: i64 = nc_sqlite3_prepare(conn, "SELECT id, name, score FROM items ORDER BY id")
    if stmt == 0 {
        return 50
    }
    let mut rows: i64 = 0
    let mut step_rc: i64 = nc_sqlite3_step(stmt)
    while step_rc == 100 {
        let mut row_rc: i64 = 0
        if rows == 0 {
            row_rc = check_expected_row(stmt, 1, "alpha", 10)
        } else {
            if rows == 1 {
                row_rc = check_expected_row(stmt, 2, "beta", 20)
            } else {
                if rows == 2 {
                    row_rc = check_expected_row(stmt, 3, "gamma", 30)
                } else {
                    row_rc = 51
                }
            }
        }
        if row_rc != 0 {
            let _fin_r: i64 = nc_sqlite3_finalize(stmt)
            return row_rc
        }
        rows = rows + 1
        step_rc = nc_sqlite3_step(stmt)
    }
    let fin_rc: i64 = nc_sqlite3_finalize(stmt)
    if step_rc != 101 {
        return 52
    }
    if fin_rc != 0 {
        return 53
    }
    if rows != 3 {
        return 54
    }
    return 0
}

fn run_e2e() -> i64
    uses [FFI("sqlite3"), FS.Read, FS.Write]
{
    let ver: i64 = nc_sqlite3_version_number()
    if ver <= 0 {
        return 100
    }

    let conn: i64 = nc_sqlite3_open(":memory:")
    if conn == 0 {
        return 101
    }

    let ddl_rc: i64 = exec_ddl(conn, "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, score INTEGER NOT NULL)")
    if ddl_rc != 0 {
        let _c_ddl: i64 = nc_sqlite3_close(conn)
        return ddl_rc
    }

    let ins1: i64 = insert_row(conn, 1, "alpha", 10)
    if ins1 != 0 {
        let _c_i1: i64 = nc_sqlite3_close(conn)
        return ins1
    }

    let ins2: i64 = insert_row(conn, 2, "beta", 20)
    if ins2 != 0 {
        let _c_i2: i64 = nc_sqlite3_close(conn)
        return ins2
    }

    let ins3: i64 = insert_row(conn, 3, "gamma", 30)
    if ins3 != 0 {
        let _c_i3: i64 = nc_sqlite3_close(conn)
        return ins3
    }

    let all_rc: i64 = verify_all_rows(conn)
    if all_rc != 0 {
        let _c_t: i64 = nc_sqlite3_close(conn)
        return all_rc
    }

    let filt_rc: i64 = verify_filtered_query_and_reset(conn)
    if filt_rc != 0 {
        let _c_f: i64 = nc_sqlite3_close(conn)
        return filt_rc
    }

    let err: i64 = nc_sqlite3_errcode(conn)
    if err != 0 {
        let _c_e: i64 = nc_sqlite3_close(conn)
        return 23
    }

    // Verify nc_sqlite3_errmsg reports a non-empty message on an invalid statement.
    let bad_stmt: i64 = nc_sqlite3_prepare(conn, "SELECT FROM")
    if bad_stmt != 0 {
        let _fin_bad: i64 = nc_sqlite3_finalize(bad_stmt)
        let _c_bad: i64 = nc_sqlite3_close(conn)
        return 25
    }
    let bad_msg: str = nc_sqlite3_errmsg(conn)
    if str_eq(bad_msg, "") {
        let _c_msg: i64 = nc_sqlite3_close(conn)
        return 26
    }

    let close_rc: i64 = nc_sqlite3_close(conn)
    if close_rc != 0 {
        return 24
    }
    return 0
}

fn main() -> i64
    uses [FFI("sqlite3"), FS.Read, FS.Write]
{
    return run_e2e()
}
