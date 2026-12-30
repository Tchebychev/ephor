use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn cli_help_exits_zero() {
    let bin = env!("CARGO_BIN_EXE_ephor");
    let output = Command::new(bin).arg("--help").output().expect("run ephor");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("scan"));
    assert!(stdout.contains("push"));
    assert!(stdout.contains("doctor"));
    assert!(stdout.contains("baseline"));

    let scan_help = Command::new(bin)
        .args(["scan", "--help"])
        .output()
        .expect("run ephor scan --help");
    assert!(scan_help.status.success());
    let scan_stdout = String::from_utf8_lossy(&scan_help.stdout);
    assert!(scan_stdout.contains("--upload"));
    assert!(scan_stdout.contains("--allow-upload-failure"));
    assert!(scan_stdout.contains("--ca-cert"));

    let push_help = Command::new(bin)
        .args(["push", "--help"])
        .output()
        .expect("run ephor push --help");
    assert!(push_help.status.success());
    let push_stdout = String::from_utf8_lossy(&push_help.stdout);
    assert!(push_stdout.contains("--mode"));
    assert!(!push_stdout.contains("--pr-number"));
    assert!(!push_stdout.contains("--pr-base-branch"));
}

#[test]
fn doctor_json_exits_two_when_engines_and_db_missing() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let empty_cache = std::env::temp_dir().join(format!("ephor-cli-missing-{nonce}"));
    fs::create_dir_all(&empty_cache).unwrap();

    let bin = env!("CARGO_BIN_EXE_ephor");
    let output = Command::new(bin)
        .args(["doctor", "--json"])
        .env("EPHOR_CACHE_DIR", &empty_cache)
        .env("PATH", "")
        .output()
        .expect("run ephor doctor");

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(parsed["osv_db_present"], serde_json::Value::Bool(false));
    assert_eq!(parsed["tools"].as_array().map(Vec::len), Some(3));

    let _ = fs::remove_dir_all(&empty_cache);
}

#[test]
fn doctor_json_exits_zero_when_cache_and_osv_db_ready() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let cache = std::env::temp_dir().join(format!("ephor-cli-ready-{nonce}"));
    let bin_dir = cache.join("bin");
    let db_dir = cache.join("osv-db");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&db_dir).unwrap();

    let ext = if cfg!(windows) { ".exe" } else { "" };
    for name in ["opengrep", "osv-scanner"] {
        fs::write(bin_dir.join(format!("{name}{ext}")), b"stub").unwrap();
    }
    fs::write(db_dir.join("npm.zip"), b"offline-db").unwrap();

    let bin = env!("CARGO_BIN_EXE_ephor");
    let output = Command::new(bin)
        .args(["doctor", "--json"])
        .env("EPHOR_CACHE_DIR", &cache)
        .env("PATH", "")
        .output()
        .expect("run ephor doctor");

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(parsed["osv_db_present"], serde_json::Value::Bool(true));
    assert_eq!(parsed["tools"][2]["source"], "builtin");
    assert_eq!(parsed["tools"][2]["available"], true);

    let _ = fs::remove_dir_all(&cache);
}
