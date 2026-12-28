#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn run(work: &Path, log: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tether"));
    cmd.args(["run", "--workspace"])
        .arg(work)
        .args(["--offline", "--log"])
        .arg(log);
    cmd
}

#[test]
fn private_log_records_launch_and_exit_without_command_data() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let work = root.join("work");
    let log = root.join("run.jsonl");
    fs::create_dir(&work).unwrap();
    let out = run(&work, Path::new("run.jsonl"))
        .current_dir(&root)
        .env("TETHER_TEST_SECRET", "private-environment")
        .args([
            "--",
            "/bin/sh",
            "-c",
            "echo private-stdout; echo private-stderr >&2; exit 42",
            "private-argument",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(42), "{out:?}");
    assert_eq!(out.stdout, b"private-stdout\n");
    assert_eq!(
        fs::metadata(&log).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let text = fs::read_to_string(log).unwrap();
    assert!(
        !text.contains("private-") && !text.contains("/bin/sh"),
        "{text}"
    );
    assert!(text.ends_with('\n'));
    let events: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["event"], "launch");
    assert_eq!(events[0]["network"], "offline");
    assert_eq!(events[1]["event"], "exit");
    assert_eq!(events[1]["code"], 42);
    assert!(!events[0]["run_id"].as_str().unwrap().is_empty());
    assert_eq!(events[0]["run_id"], events[1]["run_id"]);
    for event in events {
        assert!(event["timestamp_ms"].as_u64().unwrap() > 0);
    }
}

#[test]
fn log_must_be_new_and_outside_all_grants_without_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let work = root.join("work");
    let input = root.join("input");
    let file = root.join("shared.txt");
    let config = root.join("policy.toml");
    fs::create_dir_all(work.join("nested")).unwrap();
    fs::create_dir(&input).unwrap();
    fs::write(&file, "shared").unwrap();
    let policy = format!(
        "[filesystem]\nworkspace = 'read-write'\nread = [{input:?}]\nwrite_files = [{file:?}]"
    );
    fs::write(&config, &policy).unwrap();
    fs::write(root.join("existing"), "keep").unwrap();
    symlink(root.join("target"), root.join("link")).unwrap();
    symlink(&root, root.join("alias")).unwrap();

    let mut paths = vec![
        "work/nested/log",
        "input/log",
        "shared.txt",
        "policy.toml",
        "existing",
        "link",
        "alias/target",
    ];
    if root.join("WORK").is_dir() {
        paths.push("WORK/log");
    }
    for path in paths {
        let out = run(&work, &root.join(path))
            .arg("--config")
            .arg(&config)
            .args(["--", "/bin/sh", "-c", "touch started"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(125), "{path}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--log"),
            "{path}: {out:?}"
        );
        assert!(!work.join("started").exists());
    }
    assert!(!work.join("nested/log").exists());
    assert!(!work.join("log").exists());
    assert!(!input.join("log").exists());
    assert!(!root.join("target").exists());
    assert_eq!(fs::read_to_string(root.join("existing")).unwrap(), "keep");
    assert_eq!(fs::read_to_string(config).unwrap(), policy);
    assert_eq!(fs::read_to_string(file).unwrap(), "shared");
}
