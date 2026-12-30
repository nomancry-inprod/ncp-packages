use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn nc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nc")
}

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "nc_track3_{}_{}_{}",
        name,
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn scoped_ffi_allow_missing_and_wrong_scope() {
    let dir = temp_dir("scope");

    // 1. Allowed exact scope: FFI("sqlite")
    let ok = dir.join("ok.nc");
    fs::write(
        &ok,
        r#"
mod ok
extern fn sqlite_open() -> i64 uses [FFI("sqlite")]
fn main() -> unit uses [FFI("sqlite")] {
    let _ = sqlite_open()
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["check", "--no-manifest", ok.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "expected ok, got stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Missing capability: E204_MISSING_CAPABILITY
    let missing = dir.join("missing.nc");
    fs::write(
        &missing,
        r#"
mod missing
extern fn sqlite_open() -> i64 uses [FFI("sqlite")]
fn main() -> unit {
    let _ = sqlite_open()
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["check", "--no-manifest", missing.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("E204_MISSING_CAPABILITY"),
        "expected E204_MISSING_CAPABILITY, got:\n{}",
        combined
    );

    // 3. Wrong scope: FFI("tls") cannot call FFI("sqlite") extern
    let wrong = dir.join("wrong.nc");
    fs::write(
        &wrong,
        r#"
mod wrong
extern fn sqlite_open() -> i64 uses [FFI("sqlite")]
fn main() -> unit uses [FFI("tls")] {
    let _ = sqlite_open()
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["check", "--no-manifest", wrong.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("E221_CAPABILITY_SCOPE_EXCEEDED"),
        "expected E221_CAPABILITY_SCOPE_EXCEEDED, got:\n{}",
        combined
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_reports_scoped_ffi_in_all_formats() {
    let dir = temp_dir("audit");
    let src = dir.join("app.nc");
    fs::write(
        &src,
        r#"
mod audit_demo
extern fn sqlite_open() -> i64 uses [FFI("sqlite")]
pub fn open_db() -> i64 uses [FFI("sqlite")] {
    return sqlite_open()
}
"#,
    )
    .unwrap();

    // Human
    let human = Command::new(nc_bin())
        .args(["audit", "--no-manifest", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(human.status.success());
    let human_s = String::from_utf8_lossy(&human.stdout);
    assert!(human_s.contains("FFI(\"sqlite\")"), "{}", human_s);
    assert!(human_s.contains("ffi_scopes: [sqlite]"), "{}", human_s);

    // JSON (--ai)
    let json = Command::new(nc_bin())
        .args(["audit", "--ai", "--no-manifest", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(json.status.success());
    let json_s = String::from_utf8_lossy(&json.stdout);
    assert!(json_s.contains("\"ffi_scopes\":[\"sqlite\"]"), "{}", json_s);
    assert!(json_s.contains("FFI(\\\"sqlite\\\")"), "{}", json_s);

    // SARIF
    let sarif = Command::new(nc_bin())
        .args(["audit", "--sarif", "--no-manifest", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(sarif.status.success());
    let sarif_s = String::from_utf8_lossy(&sarif.stdout);
    assert!(sarif_s.contains("NC_CAPABILITY_SURFACE"), "{}", sarif_s);
    assert!(sarif_s.contains("sqlite"), "{}", sarif_s);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn manifest_policy_allow_ffi_and_deny_enforced() {
    let dir = temp_dir("policy");
    let manifest = dir.join("nc.toml");
    let main_nc = dir.join("main.nc");

    fs::write(
        &manifest,
        r#"
[package]
name = "ffi_pol_test"
version = "0.1.0"
entry = "main.nc"

[policy]
allow_ffi = ["sqlite"]
deny = ["FFI(\"tls\")"]
"#,
    )
    .unwrap();

    // Allowed FFI("sqlite")
    fs::write(
        &main_nc,
        r#"
mod pol_ok
extern fn sqlite_open() -> i64 uses [FFI("sqlite")]
fn main() -> unit uses [FFI("sqlite")] {
    let _ = sqlite_open()
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "expected allow_ffi sqlite to pass, stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Disallowed FFI("zstd") via allow_ffi
    fs::write(
        &main_nc,
        r#"
mod pol_bad_zstd
extern fn zstd_ver() -> i64 uses [FFI("zstd")]
fn main() -> unit uses [FFI("zstd")] {
    let _ = zstd_ver()
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("E210_POLICY_DENIED_CAPABILITY"),
        "expected E210 for zstd, got:\n{}",
        combined
    );

    // Denied FFI("tls") via deny
    fs::write(
        &main_nc,
        r#"
mod pol_bad_tls
extern fn tls_open() -> i64 uses [FFI("tls")]
fn main() -> unit uses [FFI("tls")] {
    let _ = tls_open()
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("E210_POLICY_DENIED_CAPABILITY"),
        "expected E210 for tls, got:\n{}",
        combined
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn curated_ffi_wrapper_packages_check_and_audit_cleanly() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let wrappers = [
        ("ffi_sqlite", "sqlite3"),
        ("ffi_postgres", "pq"),
        ("ffi_tls", "tls"),
        ("ffi_zstd", "zstd"),
    ];
    for (pkg, expected_scope) in wrappers {
        let manifest = root.join("packages").join(pkg).join("nc.toml");
        let check = Command::new(nc_bin())
            .args(["check", "--manifest", manifest.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "nc check failed for {}:\nstdout: {}\nstderr: {}",
            pkg,
            String::from_utf8_lossy(&check.stdout),
            String::from_utf8_lossy(&check.stderr)
        );

        let audit = Command::new(nc_bin())
            .args(["audit", "--manifest", manifest.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            audit.status.success(),
            "nc audit failed for {}:\nstderr: {}",
            pkg,
            String::from_utf8_lossy(&audit.stderr)
        );
        let audit_out = String::from_utf8_lossy(&audit.stdout);
        assert!(
            audit_out.contains(&format!("ffi_scopes: [{}]", expected_scope)),
            "expected ffi_scopes: [{}] for {}, got:\n{}",
            expected_scope,
            pkg,
            audit_out
        );

        let audit_json = Command::new(nc_bin())
            .args(["audit", "--ai", "--manifest", manifest.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(audit_json.status.success());
        let json_out = String::from_utf8_lossy(&audit_json.stdout);
        assert!(
            json_out.contains(&format!("\"ffi_scopes\":[\"{}\"]", expected_scope)),
            "expected JSON ffi_scopes for {}, got:\n{}",
            pkg,
            json_out
        );
    }
}

#[test]
fn db_ffi_e2e_tests_typecheck_and_respect_scope() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));

    // SQLite E2E test must typecheck cleanly under ffi_sqlite manifest policy.
    let sqlite_manifest = root.join("packages/ffi_sqlite/nc.toml");
    let sqlite_e2e = root.join("packages/ffi_sqlite/test_sqlite_e2e.nc");
    let sqlite_out = Command::new(nc_bin())
        .args([
            "check",
            "--manifest",
            sqlite_manifest.to_str().unwrap(),
            sqlite_e2e.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        sqlite_out.status.success(),
        "nc check failed for test_sqlite_e2e.nc:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&sqlite_out.stdout),
        String::from_utf8_lossy(&sqlite_out.stderr)
    );

    // Postgres E2E test must typecheck cleanly under ffi_postgres manifest policy
    // with the exact CI capability allowlist.
    let pg_manifest = root.join("packages/ffi_postgres/nc.toml");
    let pg_e2e = root.join("packages/ffi_postgres/test_postgres_e2e.nc");
    let pg_out = Command::new(nc_bin())
        .args([
            "check",
            "--manifest",
            pg_manifest.to_str().unwrap(),
            "--allow",
            "IO,Env,FFI(\"pq\")",
            pg_e2e.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        pg_out.status.success(),
        "nc check failed for test_postgres_e2e.nc:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pg_out.stdout),
        String::from_utf8_lossy(&pg_out.stderr)
    );
}

#[cfg(unix)]
fn find_sqlite_header() -> bool {
    let candidates = [
        "/usr/include/sqlite3.h",
        "/usr/local/include/sqlite3.h",
        "/opt/homebrew/include/sqlite3.h",
        "/opt/homebrew/opt/sqlite/include/sqlite3.h",
        "/usr/local/opt/sqlite/include/sqlite3.h",
    ];
    candidates.iter().any(|p| Path::new(p).is_file())
}

#[cfg(unix)]
fn find_c_compiler() -> Option<&'static str> {
    ["cc", "gcc", "clang"].into_iter().find(|cc| {
        Command::new(cc)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}

#[test]
fn live_sqlite_ffi_e2e_when_available() {
    #[cfg(not(unix))]
    {
        eprintln!(
            "SKIP: live SQLite C-shim link test requires POSIX cc + libsqlite3-dev \
             (use Linux db-integration or macOS cross_os_parity CI)."
        );
        return;
    }

    #[cfg(unix)]
    {
        let force = std::env::var("NC_RUN_LIVE_SQLITE_E2E").ok().as_deref() == Some("1");
        let cc = find_c_compiler();
        let has_hdr = find_sqlite_header();
        if !force && (cc.is_none() || !has_hdr) {
            eprintln!(
                "SKIP: needs C compiler ({:?}) and sqlite3.h (found={}); set NC_RUN_LIVE_SQLITE_E2E=1 to require.",
                cc, has_hdr
            );
            return;
        }
        let cc = cc.expect("C compiler required when NC_RUN_LIVE_SQLITE_E2E=1");
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = temp_dir("sqlite_live_e2e");

        let is_macos = cfg!(target_os = "macos");
        let shim_name = if is_macos {
            "libnc_sqlite3_shim.dylib"
        } else {
            "libnc_sqlite3_shim.so"
        };
        let shim_out = dir.join(shim_name);
        let shim_src = root.join("packages/ffi_sqlite/nc_sqlite3_shim.c");

        let mut shim_cmd = Command::new(cc);
        shim_cmd.args([
            "-std=c99",
            "-O2",
            "-fPIC",
            if is_macos { "-dynamiclib" } else { "-shared" },
            "-Wall",
            "-Wextra",
            "-Werror",
            "-DSQLITE_OMIT_LOAD_EXTENSION=1",
            "-DSQLITE_DQS=0",
        ]);
        if is_macos {
            shim_cmd.args(["-install_name", "@rpath/libnc_sqlite3_shim.dylib"]);
        } else {
            shim_cmd.arg("-Wpedantic");
        }
        let shim_status = shim_cmd
            .arg(&shim_src)
            .args(["-lsqlite3", "-o"])
            .arg(&shim_out)
            .output()
            .unwrap();
        assert!(
            shim_status.status.success(),
            "failed to compile nc_sqlite3_shim.c:\n{}",
            String::from_utf8_lossy(&shim_status.stderr)
        );

        let bin_out = dir.join("test_sqlite_e2e");
        let link_flags = format!("-L{} -lnc_sqlite3_shim -Wl,-rpath,{}", dir.display(), dir.display());
        let build = Command::new(nc_bin())
            .env("NC_CC_LINK_FLAGS", &link_flags)
            .args([
                "build",
                "--manifest",
                root.join("packages/ffi_sqlite/nc.toml").to_str().unwrap(),
                root.join("packages/ffi_sqlite/test_sqlite_e2e.nc")
                    .to_str()
                    .unwrap(),
                "-o",
                bin_out.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "nc build failed for test_sqlite_e2e.nc:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );

        let run = Command::new(&bin_out).output().unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            run.status.success(),
            "test_sqlite_e2e failed with code {:?}:\nstdout: {}\nstderr: {}",
            run.status.code(),
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
    }
}
