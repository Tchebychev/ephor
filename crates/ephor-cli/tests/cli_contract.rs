use std::process::Command;

#[test]
fn cli_help_exits_zero() {
    let bin = env!("CARGO_BIN_EXE_ephor");
    let output = Command::new(bin).arg("--help").output().expect("run ephor");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("scan"));
    assert!(stdout.contains("doctor"));
    assert!(stdout.contains("baseline"));
}

#[test]
fn doctor_json_emits_valid_json() {
    let bin = env!("CARGO_BIN_EXE_ephor");
    let output = Command::new(bin)
        .args(["doctor", "--json"])
        .output()
        .expect("run ephor doctor");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert!(parsed.get("tools").is_some());
}
