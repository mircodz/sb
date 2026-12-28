#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;

fn tether(action: &str, work: &Path, config: &Path) -> Command {
    configured(action, work, Some(config), None)
}

fn configured(action: &str, work: &Path, config: Option<&Path>, profile: Option<&str>) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tether"));
    cmd.arg(action).arg("--workspace").arg(work);
    if let Some(path) = config {
        cmd.arg("--config").arg(path);
    }
    if let Some(name) = profile {
        cmd.arg("--profile").arg(name);
    }
    if action == "run" {
        cmd.args(["--offline", "--"]);
    }
    cmd
}

#[test]
fn descendants_can_read_inputs_but_only_change_outputs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let work = root.join("work");
    let input = root.join("input with \"quotes\"");
    let output = root.join("output");
    let outside = root.join("outside");
    let config = root.join("policy.toml");
    for path in [&work, &input, &output] {
        fs::create_dir(path).unwrap();
    }
    fs::write(work.join("source"), "source").unwrap();
    fs::write(input.join("data"), "data").unwrap();
    fs::write(&outside, "private").unwrap();
    symlink(&outside, output.join("link")).unwrap();
    fs::write(
        &config,
        format!("[filesystem]\nworkspace = 'read-only'\nread = [{input:?}]\nwrite = [{output:?}]"),
    )
    .unwrap();

    let valid = tether("validate", &work, &config).output().unwrap();
    assert!(valid.status.success(), "{valid:?}");
    let explanation = tether("explain", &work, &config).output().unwrap();
    assert!(explanation.status.success(), "{explanation:?}");
    let text = String::from_utf8(explanation.stdout).unwrap();
    assert!(text.contains("network: denied"));
    assert!(text.contains("workspace: read-only"));
    assert!(text.contains("TETHER_READ_0: read-only"));
    assert!(text.contains("TETHER_WRITE_0: read-write"));

    let out = tether("run", &work, &config)
        .env("TETHER_WRITE_0", &work)
        .env("TETHER_READ_1", &outside)
        .args([
            "/bin/sh",
            "-c",
            "/bin/bash -ec \"$1\" child \"$2\"; exit $?",
            "test",
            r#"
            test -z "${TETHER_READ_1+x}"
            cat source "$TETHER_READ_0/data" > "$HOME/cache"
            cat "$HOME/cache" > "$TETHER_WRITE_0/result"
            cat "$TETHER_WRITE_0/result" > "$TMPDIR/again"
            for f in source "$TETHER_READ_0/data"; do
                if echo changed > "$f"; then exit 11; fi
                if rm -f "$f"; then exit 12; fi
            done
            if touch created; then exit 13; fi
            if touch "$TETHER_READ_0/created"; then exit 14; fi
            if cat "$TETHER_WRITE_0/link"; then exit 15; fi
            if echo changed > "$TETHER_WRITE_0/link"; then exit 16; fi
            if cat "$1"; then exit 17; fi
            echo "$PWD"
            echo "$TETHER_READ_0"
            echo "$TETHER_WRITE_0"
        "#,
        ])
        .arg(&config)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let paths: Vec<_> = stdout.lines().map(Path::new).collect();
    #[cfg(target_os = "linux")]
    assert_eq!(
        paths,
        [
            Path::new("/workspace"),
            Path::new("/grants/READ_0"),
            Path::new("/grants/WRITE_0")
        ]
    );
    #[cfg(target_os = "macos")]
    assert_eq!(paths, [&work, &input, &output]);
    for path in paths {
        assert!(text.contains(&format!("-> {path:?}")), "{text}");
    }
    assert_eq!(
        fs::read_to_string(output.join("result")).unwrap(),
        "sourcedata"
    );
    assert_eq!(fs::read_to_string(work.join("source")).unwrap(), "source");
    assert_eq!(fs::read_to_string(input.join("data")).unwrap(), "data");
    assert_eq!(fs::read_to_string(outside).unwrap(), "private");
}

#[test]
fn named_profiles_are_independent() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let work = root.join("work");
    let output = root.join("output");
    let config = root.join("policy.toml");
    fs::create_dir(&work).unwrap();
    fs::create_dir(&output).unwrap();
    fs::write(
        &config,
        format!(
            r#"
        [profiles.review.filesystem]
        workspace = "read-only"

        [profiles.edit.filesystem]
        workspace = "read-write"
        write = [{output:?}]
    "#
        ),
    )
    .unwrap();
    let profile = |action, name| configured(action, &work, Some(&config), Some(name));
    let valid = profile("validate", "edit").output().unwrap();
    assert!(valid.status.success(), "{valid:?}");
    let edit = profile("run", "edit")
        .args([
            "/bin/sh",
            "-ec",
            "echo edited > source; cat source > \"$TETHER_WRITE_0/result\"",
        ])
        .output()
        .unwrap();
    assert!(edit.status.success(), "{edit:?}");
    let explanation = profile("explain", "review").output().unwrap();
    assert!(explanation.status.success(), "{explanation:?}");
    let text = String::from_utf8(explanation.stdout).unwrap();
    assert!(text.contains("profile: review") && text.contains("workspace: read-only"));
    assert!(!text.contains("TETHER_WRITE_0"));
    let review = profile("run", "review")
        .env("TETHER_PROFILE", "edit")
        .args([
            "/bin/sh",
            "-ec",
            r#"
            test -z "${TETHER_WRITE_0+x}"
            cat source
            if echo changed > source; then exit 11; fi
            if cat "$1"; then exit 12; fi
        "#,
            "review",
        ])
        .arg(output.join("result"))
        .output()
        .unwrap();
    assert!(review.status.success(), "{review:?}");
    assert_eq!(review.stdout, b"edited\n");
    assert_eq!(fs::read_to_string(work.join("source")).unwrap(), "edited\n");
    assert_eq!(
        fs::read_to_string(output.join("result")).unwrap(),
        "edited\n"
    );
}

#[test]
fn profile_errors_never_fall_back_to_writable_access() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    fs::create_dir(&work).unwrap();
    let config = dir.path().join("policy.toml");
    let single = "[filesystem]\nworkspace = 'read-write'";
    let named = "[profiles.edit.filesystem]\nworkspace = 'read-write'";
    let mixed = format!("{single}\n{named}");
    let invalid = format!("{named}\n[profiles.'bad name'.filesystem]\nworkspace = 'read-only'");
    let unsupported = format!("{named}\n[profiles.review.network]\nallow = true");
    let overlap = format!("{named}\nread = [{:?}]", work.canonicalize().unwrap());
    for (contents, name) in [
        (None, Some("edit")),
        (Some(single), Some("edit")),
        (Some(named), None),
        (Some(named), Some("Edit")),
        (Some(&mixed), None),
        (Some(&mixed), Some("edit")),
        (Some(&invalid), Some("edit")),
        (Some(&unsupported), Some("edit")),
        (Some(&overlap), Some("edit")),
    ] {
        let path = contents.map(|text| {
            fs::write(&config, text).unwrap();
            config.as_path()
        });
        for action in ["validate", "explain", "run"] {
            let mut cmd = configured(action, &work, path, name);
            cmd.env("TETHER_PROFILE", "edit");
            if action == "run" {
                cmd.args(["/bin/sh", "-c", "echo ran; echo ran > marker"]);
            }
            let out = cmd.output().unwrap();
            assert_eq!(
                out.status.code(),
                Some(125),
                "{action} {contents:?} {name:?}: {out:?}"
            );
            assert!(out.stdout.is_empty() && !out.stderr.is_empty());
            assert!(!work.join("marker").exists());
        }
    }
}

#[test]
fn invalid_policies_fail_before_execution() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let work = root.join("work");
    let nested = work.join("nested");
    let input = root.join("input");
    let alias = root.join("alias");
    let config = root.join("policy.toml");
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir(&input).unwrap();
    symlink(&input, &alias).unwrap();
    for rule in [
        "read = [".to_string(),
        "write = ['relative']".into(),
        "write = ['/']".into(),
        "read = ['/dev']".into(),
        "deny = ['.env']".into(),
        "[network]\nallow = ['example.org']".into(),
        format!("read = [{alias:?}]"),
        format!("read = [{config:?}]"),
        format!("read = [{:?}]", root.join("absent")),
        format!("read = [{input:?}]\nwrite = [{input:?}]"),
        format!("write = [{work:?}]"),
        format!("write = [{nested:?}]"),
        format!("read = [{root:?}]"),
    ] {
        fs::write(
            &config,
            format!("[filesystem]\nworkspace = 'read-write'\n{rule}"),
        )
        .unwrap();
        for action in ["validate", "explain", "run"] {
            let mut cmd = tether(action, &work, &config);
            if action == "run" {
                cmd.args(["/bin/sh", "-c", "echo ran > marker; echo ran"]);
            }
            let out = cmd.output().unwrap();
            assert_eq!(out.status.code(), Some(125), "{action} {rule}: {out:?}");
            assert!(out.stdout.is_empty() && !out.stderr.is_empty());
            assert!(!work.join("marker").exists());
        }
    }
}

#[test]
fn workspace_policy_is_never_implicitly_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    fs::create_dir(&work).unwrap();
    let local = work.join("tether.toml");
    fs::write(&local, "[filesystem]\nworkspace = 'read-only'").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tether"))
        .current_dir(&work)
        .args([
            "run",
            "--workspace",
            ".",
            "--offline",
            "--",
            "/bin/sh",
            "-c",
            "echo ok > marker",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(fs::read_to_string(work.join("marker")).unwrap(), "ok\n");
    let out = tether("validate", &work, &local).output().unwrap();
    assert_eq!(out.status.code(), Some(125), "{out:?}");

    let trusted = dir.path().join("trusted.toml");
    fs::write(&trusted, "[filesystem]\nworkspace = 'read-write'").unwrap();
    let out = tether("run", &work, &trusted)
        .args(["/bin/sh", "-c", "rm marker"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!work.join("marker").exists());
}
