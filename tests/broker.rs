#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use std::time::Duration;

#[test]
fn only_approved_requests_reach_the_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let work = root.join("work");
    fs::create_dir(&work).unwrap();
    let log = root.join("events.jsonl");
    let config = root.join("policy.toml");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    fs::write(
        &config,
        format!(
            r#"
        [profiles.fetch.filesystem]
        workspace = "read-only"
        [profiles.fetch.network]
        default = "deny"
        allow = [{{host="localhost", ports=[{port}]}}, {{cidr="127.0.0.1/32", ports=[{port}]}}]
        [profiles.fetch.proxy]
        default = "deny"
        rules = [
            {{path="/allowed/private", action="deny"}},
            {{host="localhost", methods=["GET"], path="/allowed/*", grpc=false, action="allow"}}
        ]
    "#
        ),
    )
    .unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(&stream);
        let mut lines = vec![];
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            lines.push(line);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
            .unwrap();
        lines
    });
    let out = Command::new(env!("CARGO_BIN_EXE_tether"))
        .arg("run")
        .arg("--workspace")
        .arg(&work)
        .arg("--config")
        .arg(&config)
        .args(["--profile", "fetch", "--broker", "--log"])
        .arg(&log)
        .args([
            "--",
            "/bin/bash",
            "-ec",
            r#"
            base=http://localhost:$1/allowed
            if "$TETHER_CLIENT" request "$base/private"; then exit 11; fi
            if "$TETHER_CLIENT" request --method POST "$base/data"; then exit 12; fi
            if "$TETHER_CLIENT" request "http://127.0.0.1:$1/allowed/data"; then exit 13; fi
            if "$TETHER_CLIENT" request "http://localhost:1/allowed/data"; then exit 14; fi
            if (exec 5<>/dev/tcp/127.0.0.1/$1); then exit 15; fi
            "$TETHER_CLIENT" request "$base/data?secret=omitted"
        "#,
            "child",
        ])
        .arg(port.to_string())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"hello");
    let lines = server.join().unwrap();
    assert_eq!(lines[0], "GET /allowed/data?secret=omitted HTTP/1.1\r\n");
    let events = fs::read_to_string(log).unwrap();
    assert!(!events.contains("omitted") && !events.contains("hello"));
    let records: Vec<serde_json::Value> = events
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(records.iter().all(|e| e["run_id"] == records[0]["run_id"]));
    assert!(records.iter().any(|e| e["event"] == "dns"));
    assert!(
        records
            .iter()
            .any(|e| e["event"] == "flow" && e["status"] == 200)
    );
    let summary = records.iter().find(|e| e["event"] == "summary").unwrap();
    assert_eq!(summary["allowed"], 1);
    assert_eq!(summary["denied"], 4);
    assert_eq!(summary["response_bytes"], 5);
    assert_eq!(records.last().unwrap()["event"], "exit");
}

#[test]
fn broken_broker_does_not_enable_direct_networking() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let config = root.join("policy.toml");
    let work = root.join("project");
    fs::create_dir(&work).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    fs::write(&config, format!("[filesystem]\nworkspace='read-only'\n[network]\nallow=[{{cidr='127.0.0.1/32', ports=[{port}]}}]")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tether"))
        .arg("run")
        .arg("--workspace")
        .arg(&work)
        .arg("--config")
        .arg(&config)
        .args([
            "--broker",
            "--",
            "/bin/bash",
            "-ec",
            r#"
            printf 'invalid frame' >&3
            if "$TETHER_CLIENT" request "http://127.0.0.1:$1/"; then exit 11; fi
            if (exec 5<>/dev/tcp/127.0.0.1/$1); then exit 12; fi
            echo isolated
        "#,
            "child",
        ])
        .arg(port.to_string())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125), "{out:?}");
    assert_eq!(out.stdout, b"isolated\n");
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn explicit_network_mode_must_match_the_policy() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    let config = dir.path().join("policy.toml");
    fs::create_dir(&work).unwrap();
    for (mode, network) in [
        ("--broker", ""),
        ("--offline", "[network]\ndefault='allow'"),
    ] {
        fs::write(
            &config,
            format!("[filesystem]\nworkspace='read-write'\n{network}"),
        )
        .unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_tether"))
            .arg("run")
            .arg("--workspace")
            .arg(&work)
            .arg("--config")
            .arg(&config)
            .args([mode, "--", "/bin/sh", "-c", "echo ran > marker"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(125), "{out:?}");
        assert!(!work.join("marker").exists());
    }
}
