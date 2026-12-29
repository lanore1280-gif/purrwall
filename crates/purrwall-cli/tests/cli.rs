use std::process::Command;

#[test]
fn example_command_outputs_parseable_json() {
    let output = Command::new(env!("CARGO_BIN_EXE_purrwall"))
        .arg("example")
        .output()
        .unwrap();
    assert!(output.status.success());
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["schema_version"], 1);
    assert_eq!(document["backend"], "meow");
    assert_eq!(document["proxies"][0]["type"], "vless");
}

#[test]
fn unknown_command_fails() {
    let output = Command::new(env!("CARGO_BIN_EXE_purrwall"))
        .arg("not-a-command")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown command"));
}

#[test]
fn help_does_not_require_configuration() {
    let output = Command::new(env!("CARGO_BIN_EXE_purrwall"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("purrwall check"));
}
