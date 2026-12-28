#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;

fn tether(root: &Path, action: &str, settings: &str) -> Command {
    let config = root.join("policy.toml");
    fs::write(
        &config,
        format!("[filesystem]\nworkspace = 'read-write'\n{settings}"),
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_tether"));
    command
        .arg(action)
        .arg("--workspace")
        .arg(root.join("work"))
        .arg("--config")
        .arg(config);
    if action == "run" {
        command.args(["--offline", "--", "/bin/sh", "-ec"]);
    }
    command
}

#[test]
fn exclusions_protect_files_trees_and_their_ancestors() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let work = root.join("work");
    fs::create_dir_all(work.join(".git/nested")).unwrap();
    fs::create_dir_all(work.join("private/subdir")).unwrap();
    let files = [
        ".env",
        ".git/config",
        ".git/nested/key",
        "private/subdir/secret",
        "quoted\"file",
    ];
    for file in files {
        fs::write(work.join(file), "original").unwrap();
    }
    symlink(".env", work.join("alias")).unwrap();
    let settings = r#"deny = ['.env', '.git/config', '.git/nested/key', 'private', 'quoted"file']"#;
    let explanation = tether(&root, "explain", settings).output().unwrap();
    assert!(explanation.status.success(), "{explanation:?}");
    assert!(
        String::from_utf8(explanation.stdout)
            .unwrap()
            .contains("workspace deny: \".git/config\"")
    );
    let out = tether(&root, "run", settings)
        .arg(
            r#"
        for f in .env .git/config .git/nested/key private/subdir/secret 'quoted"file' alias; do
            if cat "$f"; then exit 11; fi
            if echo changed > "$f"; then exit 12; fi
        done
        if rm .env; then exit 13; fi
        if rm .git/config; then exit 14; fi
        if rm private/subdir/secret; then exit 15; fi
        if mv .git moved; then exit 16; fi
        if mv .git/nested moved; then exit 17; fi
        if mv private moved; then exit 18; fi
        if touch private/new; then exit 19; fi
        if ln .env copy; then exit 20; fi
        echo allowed > .git/nested/sibling
        cat .git/nested/sibling > result
    "#,
        )
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty());
    for file in files {
        assert_eq!(fs::read_to_string(work.join(file)).unwrap(), "original");
    }
    assert_eq!(
        fs::read_to_string(work.join("result")).unwrap(),
        "allowed\n"
    );
    assert!(!work.join("private/new").exists());
}

#[test]
fn exact_file_grants_and_private_scratch_do_not_grant_their_neighbors() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::create_dir(root.join("work")).unwrap();
    let input = root.join("input");
    let output = root.join("output");
    let neighbor = root.join("neighbor");
    fs::write(&input, "data").unwrap();
    fs::write(&output, "old").unwrap();
    fs::write(&neighbor, "private").unwrap();
    let settings = format!(
        "read_files = [{input:?}]\nwrite_files = [{output:?}]\nscratch = ['build', 'cache']"
    );
    for _ in 0..2 {
        let out = tether(&root, "run", &settings)
            .env("TETHER_SCRATCH_2", &root)
            .args([
                r#"
                test -z "${TETHER_SCRATCH_2+x}"
                test ! -e "$TETHER_SCRATCH_0/data"
                cat "$TETHER_READ_FILE_0" > "$TETHER_SCRATCH_0/data"
                cat "$TETHER_SCRATCH_0/data" > "$TETHER_SCRATCH_1/cache"
                cat "$TETHER_SCRATCH_1/cache" > "$TETHER_WRITE_FILE_0"
                if echo changed > "$TETHER_READ_FILE_0"; then exit 11; fi
                if rm "$TETHER_WRITE_FILE_0"; then exit 12; fi
                if cat "$1"; then exit 13; fi
                if echo changed > "$1"; then exit 14; fi
                cat "$TETHER_WRITE_FILE_0"
            "#,
                "run",
            ])
            .arg(&neighbor)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(out.stdout, b"data");
    }
    assert_eq!(fs::read_to_string(&input).unwrap(), "data");
    assert_eq!(fs::read_to_string(&output).unwrap(), "data");
    assert_eq!(fs::read_to_string(&neighbor).unwrap(), "private");
}

#[test]
fn unsafe_or_unsupported_rules_do_not_start_the_command() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let work = root.join("work");
    fs::create_dir_all(work.join("sub")).unwrap();
    fs::write(work.join("sub/key"), "data").unwrap();
    fs::write(work.join("file"), "data").unwrap();
    fs::hard_link(work.join("sub/key"), root.join("alias")).unwrap();
    symlink("sub", work.join("link")).unwrap();
    symlink("file", work.join("symlink")).unwrap();
    fs::write(root.join("spoofed-home-file"), "data").unwrap();
    for settings in [
        "deny = ['']".into(),
        "deny = ['.']".into(),
        "deny = ['../alias']".into(),
        "deny = ['sub/../file']".into(),
        "deny = ['missing']".into(),
        "deny = ['sub/key']".into(),
        "deny = ['sub']".into(),
        "deny = ['symlink']".into(),
        "deny = ['link/key']".into(),
        "deny = ['file', 'file']".into(),
        "scratch = ['..']".into(),
        "scratch = ['tmp', 'tmp']".into(),
        "read_files = ['~/spoofed-home-file']".into(),
        format!("deny = [{:?}]", work.join("file")),
        format!("read_files = [{:?}]", work.join("file")),
        format!("read_files = [{:?}]", root.join("alias")),
        format!("write_files = [{:?}]", root.join("policy.toml")),
        format!("write_files = [{work:?}]"),
    ] {
        let out = tether(&root, "run", &settings)
            .env("HOME", &root)
            .arg("echo ran > marker")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(125), "{settings}: {out:?}");
        assert!(!work.join("marker").exists());
    }
}
