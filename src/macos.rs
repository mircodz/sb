use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, ExitStatus};

use crate::policy::{Access, Policy};

pub fn run(
    policy: &Policy,
    command: &[OsString],
    broker: Option<&std::os::unix::net::UnixStream>,
) -> io::Result<ExitStatus> {
    let scratch = tempfile::Builder::new()
        .prefix("tether-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")?;
    let home = scratch.path().join("home");
    let tmp = scratch.path().join("tmp");
    fs::create_dir(&home)?;
    fs::create_dir(&tmp)?;

    let mut child = Command::new("/usr/bin/sandbox-exec");
    child.env_clear();
    parameter(&mut child, "SCRATCH", scratch.path());
    let mut profile = String::from(include_str!("offline.sb"));
    if policy.network.is_some() {
        let client = std::env::current_exe()?.canonicalize()?;
        parameter(&mut child, "CLIENT", &client);
        child.env("TETHER_CLIENT", client);
        profile.push_str("\n(allow file-read* (literal (param \"CLIENT\")))\n");
    }
    for (i, grant) in policy.grants().enumerate() {
        grant.verify(&grant.host.symlink_metadata()?)?;
        parameter(&mut child, &format!("GRANT_{i}"), &grant.host);
        let operations = match grant.access {
            Access::ReadOnly => "file-read*",
            Access::ReadWrite => "file-read* file-write*",
        };
        let filter = if grant.file { "literal" } else { "subpath" };
        profile.push_str(&format!(
            "\n(allow {operations} ({filter} (param \"GRANT_{i}\")))\n"
        ));
        if grant.file && grant.access == Access::ReadWrite {
            profile.push_str(&format!(
                "(deny file-write-unlink (literal (param \"GRANT_{i}\")))\n"
            ));
        }
    }
    // Keep each ancestor in place while allowing unrelated sibling writes.
    for (i, (relative, protection)) in policy.protections.iter().enumerate() {
        let path = policy.workspace.host.join(relative);
        protection.verify(&path.symlink_metadata()?)?;
        parameter(&mut child, &format!("PROTECT_{i}"), &path);
        let (operations, filter) = if protection.masked {
            (
                "file-read* file-write* process-exec",
                if protection.directory {
                    "subpath"
                } else {
                    "literal"
                },
            )
        } else {
            ("file-write-unlink", "literal")
        };
        profile.push_str(&format!(
            "(deny {operations} ({filter} (param \"PROTECT_{i}\")))\n"
        ));
    }
    child
        .args(["-p", &profile, "--"])
        .args(command)
        .current_dir(&policy.workspace.host)
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", home)
        .env("TMPDIR", tmp);
    policy.set_paths(&mut child);
    policy.create_scratch(&scratch.path().join("scratch"), &mut child)?;
    restrict_inheritance()?;
    crate::broker::attach(&mut child, broker)?;
    child.status()
}

// Never interpolate a path into Seatbelt source, even for trusted configs.
fn parameter(child: &mut Command, name: &str, path: &std::path::Path) {
    let mut param = OsString::from(format!("{name}="));
    param.push(path);
    child.arg("-D").arg(param);
}

// Seatbelt does not revoke access to open files. This launcher is single-threaded.
fn restrict_inheritance() -> io::Result<()> {
    for entry in fs::read_dir("/dev/fd")? {
        let fd: i32 = entry?.file_name().to_string_lossy().parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid descriptor in /dev/fd")
        })?;
        // SAFETY: F_SETFD takes an integer argument and checks the fd in the kernel.
        if fd > 2 && unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
