use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, ExitStatus};

pub fn run(workspace: &Path, command: &[OsString]) -> io::Result<ExitStatus> {
    let scratch = tempfile::Builder::new()
        .prefix("tether-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")?;
    let home = scratch.path().join("home");
    let tmp = scratch.path().join("tmp");
    fs::create_dir(&home)?;
    fs::create_dir(&tmp)?;

    let mut child = Command::new("/usr/bin/sandbox-exec");
    for (name, path) in [("WORKSPACE=", workspace), ("SCRATCH=", scratch.path())] {
        let mut param = OsString::from(name);
        param.push(path);
        child.arg("-D").arg(param);
    }
    child
        .args(["-p", include_str!("offline.sb"), "--"])
        .args(command)
        .current_dir(workspace)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", home)
        .env("TMPDIR", tmp);
    restrict_inheritance()?;
    child.status()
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
