#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;

fn sandbox(path: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tether"));
    cmd.args(["run", "--workspace"])
        .arg(path)
        .args(["--offline", "--"]);
    cmd
}

#[test]
fn workspace_and_private_environment() {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("work with \"quotes\"");
    fs::create_dir(&workspace).unwrap();
    let out = sandbox(&workspace)
        .env("TETHER_TEST_SECRET", "not for children")
        .args([
            "/bin/sh",
            "-ec",
            r#"
            test -z "${TETHER_TEST_SECRET+x}"
            echo ok > inside
            cat inside > "$HOME/test"
            cat "$HOME/test" > "$TMPDIR/test"
            cat "$TMPDIR/test"
            echo "$HOME"
            echo "$TMPDIR"
        "#,
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        fs::read_to_string(workspace.join("inside")).unwrap(),
        "ok\n"
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let mut lines = stdout.lines();
    assert_eq!(lines.next(), Some("ok"));
    #[cfg(target_os = "macos")]
    for _ in 0..2 {
        let path = Path::new(lines.next().unwrap());
        assert!(path.starts_with("/private/tmp") && !path.exists());
    }
    #[cfg(target_os = "linux")]
    {
        assert_eq!(lines.collect::<Vec<_>>(), ["/home", "/tmp"]);
        let second = sandbox(&workspace)
            .args([
                "/bin/sh",
                "-ec",
                "test ! -e /home/test; test ! -e /tmp/test; cat inside",
            ])
            .output()
            .unwrap();
        assert!(second.status.success(), "{second:?}");
    }
}

#[test]
fn descendants_cannot_read_write_or_delete_a_sibling() {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("work");
    fs::create_dir(&workspace).unwrap();
    let other = dir.path().join("outside");
    fs::write(&other, "fixture").unwrap();
    symlink(&other, workspace.join("link")).unwrap();
    for script in [
        "cat ../outside",
        "cat link",
        "echo oops > link",
        "rm ../outside",
        "cat \"$1\"",
        "rm \"$1\"",
    ] {
        let out = sandbox(&workspace)
            .args([
                "/bin/sh",
                "-c",
                "/bin/bash -c \"$1\" child \"$2\"; exit $?",
                "test",
                script,
            ])
            .arg(&other)
            .output()
            .unwrap();
        assert!(
            matches!(out.status.code(), Some(1 | 2)),
            "{script}: {out:?}"
        );
        // Linux hides the path in a different root; Seatbelt rejects access in place.
        let expected = if cfg!(target_os = "linux") {
            "No such file or directory"
        } else {
            "Operation not permitted"
        };
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(expected),
            "{script}: {out:?}"
        );
        assert_eq!(fs::read_to_string(&other).unwrap(), "fixture");
    }
}

#[test]
fn denies_loopback_connections() {
    let dir = tempfile::tempdir().unwrap();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port().to_string();
    let args = ["-c", "exec 3<>/dev/tcp/127.0.0.1/$1", "connect", &port];
    assert!(
        Command::new("/bin/bash")
            .args(args)
            .output()
            .unwrap()
            .status
            .success()
    );
    let out = sandbox(dir.path())
        .arg("/bin/bash")
        .args(args)
        .output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Operation not permitted"),
        "{out:?}"
    );
}

#[test]
fn invalid_workspace_does_not_run_command() {
    let dir = tempfile::tempdir().unwrap();
    let canary = dir.path().join("should-not-exist");
    let out = sandbox(Path::new("/"))
        .arg("/usr/bin/touch")
        .arg(&canary)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125));
    assert!(!canary.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_uses_a_private_root_and_pid_namespace() {
    let dir = tempfile::tempdir().unwrap();
    let out = sandbox(dir.path())
        .args([
            "/bin/sh",
            "-ec",
            r#"
            test "$$" -eq 1
            test "$PWD" = /workspace
            test ! -e /proc
            test ! -e /sys
            test ! -e /etc/passwd
            test -x /bin/sh
            echo ok >/dev/null
        "#,
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn preserves_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let out = sandbox(dir.path())
        .args(["/bin/sh", "-c", "exit 42"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(42), "{out:?}");
}
