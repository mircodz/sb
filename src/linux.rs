use std::ffi::OsString;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::{env, fs, io};

use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use rustix::mount::{
    MountFlags as Mount, MountPropagationFlags as Propagation, UnmountFlags, mount, mount_bind,
    mount_change, mount_remount, unmount,
};
use rustix::process::{getgid, getuid, pivot_root};
use rustix::thread::{UnshareFlags as Ns, set_no_new_privs, unshare_unsafe};

use crate::policy::{Access, Grant, Policy};

pub fn run(
    policy: &Policy,
    command: &[OsString],
    broker: Option<&std::os::unix::net::UnixStream>,
) -> io::Result<ExitStatus> {
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();
    if uid == 0 || gid == 0 {
        return Err(io::Error::other(
            "run tether as an unprivileged user, not root",
        ));
    }
    set_no_new_privs(true)?;
    // SAFETY: this single-threaded launcher never unshares its descriptor table.
    unsafe { unshare_unsafe(Ns::NEWUSER) }
        .map_err(|e| io::Error::other(format!("creating user namespace: {e}")))?;
    for (path, value) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("{uid} {uid} 1")),
        ("/proc/self/gid_map", format!("{gid} {gid} 1")),
    ] {
        fs::write(path, value)
            .map_err(|e| io::Error::other(format!("mapping user namespace ({path}): {e}")))?;
    }
    // SAFETY: as above. The next child will be PID 1 in the new namespace.
    unsafe { unshare_unsafe(Ns::NEWNS | Ns::NEWPID | Ns::NEWNET | Ns::NEWIPC | Ns::NEWUTS) }
        .map_err(|e| io::Error::other(format!("creating sandbox namespaces: {e}")))?;
    // Bind sources must belong to this mount namespace. Pin all before hiding /tmp.
    let mut sources = Vec::new();
    for grant in policy.grants() {
        let source = fs::File::from(openat2(
            CWD,
            &grant.host,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?);
        grant.verify(&source.metadata()?)?;
        sources.push((grant, source));
    }
    let client = if policy.network.is_some() {
        // /proc/self/exe refers to the original mount namespace. Reopen its
        // path in this namespace and check that it still names this executable.
        let running = fs::metadata("/proc/self/exe")?;
        let file = fs::File::from(openat2(
            CWD,
            env::current_exe()?,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?);
        let pinned = file.metadata()?;
        if (running.dev(), running.ino()) != (pinned.dev(), pinned.ino()) {
            return Err(io::Error::other("request client changed during setup"));
        }
        Some(file)
    } else {
        None
    };
    setup_root(policy, sources, client)
        .map_err(|e| io::Error::other(format!("building private root: {e}")))?;
    env::set_current_dir(&policy.workspace.guest)?;

    // SAFETY: mark inherited descriptors close-on-exec, without closing any Rust owns.
    if unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    restrict_sockets()?;
    let mut child = Command::new(&command[0]);
    child
        .args(&command[1..])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/home")
        .env("TMPDIR", "/tmp");
    if policy.network.is_some() {
        child.env("TETHER_CLIENT", "/tether-client");
    }
    policy.create_scratch(Path::new("/scratch"), &mut child)?;
    policy.set_paths(&mut child);
    crate::broker::attach(&mut child, broker)?;
    child.status()
}

fn fd_path(file: &fs::File) -> String {
    format!("/proc/self/fd/{}", file.as_raw_fd())
}

fn setup_root(
    policy: &Policy,
    sources: Vec<(&Grant, fs::File)>,
    client: Option<fs::File>,
) -> io::Result<()> {
    let at =
        |stage: &'static str| move |e: rustix::io::Errno| io::Error::other(format!("{stage}: {e}"));
    mount_change("/", Propagation::PRIVATE | Propagation::REC).map_err(at("mount propagation"))?;
    let safe = Mount::NOSUID | Mount::NODEV;
    mount("tmpfs", "/tmp", "tmpfs", safe, c"mode=0755").map_err(at("tmpfs"))?;
    env::set_current_dir("/tmp")?;
    for name in ["bin", "lib", "lib64", "usr/bin", "usr/lib", "usr/lib64"] {
        let source = Path::new("/").join(name);
        if source.try_exists()? {
            fs::create_dir_all(name)?;
            mount_bind(&source, name).map_err(at(name))?;
            mount_remount(name, Mount::BIND | Mount::RDONLY | safe, "")
                .map_err(at("read-only runtime"))?;
        }
    }
    for dir in ["dev", "home", "tmp"] {
        fs::create_dir(dir)?;
    }
    fs::File::create("dev/null")?;
    mount_bind("/dev/null", "dev/null").map_err(at("dev/null"))?;
    if let Some(client) = client {
        fs::File::create("tether-client")?;
        mount_bind(fd_path(&client).as_str(), "tether-client").map_err(at("client bind"))?;
        mount_remount("tether-client", Mount::BIND | Mount::RDONLY | safe, "")
            .map_err(at("client flags"))?;
    }
    for (grant, source) in sources {
        // Only internal mount names, relative to the new root, are used as targets.
        let target = grant.guest.strip_prefix("/").unwrap();
        if grant.file {
            fs::create_dir_all("grants")?;
            fs::File::create(target)?;
        } else {
            fs::create_dir_all(target)?;
        }
        mount_bind(fd_path(&source).as_str(), target).map_err(at("grant bind"))?;
        let mut flags = Mount::BIND | safe;
        if grant.access == Access::ReadOnly {
            flags |= Mount::RDONLY;
        }
        mount_remount(target, flags, "").map_err(at("grant flags"))?;
    }
    if !policy.protections.is_empty() {
        mask_workspace(policy, safe)?;
    }

    // Stack the old root on the new one, detach it and discard the old cwd.
    pivot_root(".", ".").map_err(at("pivot_root"))?;
    unmount(".", UnmountFlags::DETACH).map_err(at("detach"))
}

fn mask_workspace(policy: &Policy, safe: Mount) -> io::Result<()> {
    // The temporary source mount disappears before launch. Only read-only,
    // mode-000 placeholders remain visible, never their writable backing paths.
    fs::create_dir("masks")?;
    mount("tmpfs", "masks", "tmpfs", safe, c"mode=0700")?;
    fs::create_dir("masks/directory")?;
    fs::File::create("masks/file")?;
    for mask in ["masks/directory", "masks/file"] {
        fs::set_permissions(mask, fs::Permissions::from_mode(0))?;
    }
    let workspace = fs::File::open("workspace")?;
    let pin = |relative: &Path| -> io::Result<fs::File> {
        Ok(fs::File::from(openat2(
            &workspace,
            relative,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        )?))
    };
    // BTreeMap visits ancestors first. Give each its own mount point so a
    // rename cannot move a masked child aside. Bind only to pinned targets.
    for (relative, protection) in &policy.protections {
        let target = pin(relative)?;
        protection.verify(&target.metadata()?)?;
        let fd = fd_path(&target);
        if protection.masked {
            let source = if protection.directory {
                "masks/directory"
            } else {
                "masks/file"
            };
            mount_bind(source, fd.as_str())?;
            let mounted = pin(relative)?;
            let expected = fs::metadata(source)?;
            let actual = mounted.metadata()?;
            if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
                return Err(io::Error::other("workspace mask installation failed"));
            }
            mount_remount(
                fd_path(&mounted).as_str(),
                Mount::BIND | Mount::RDONLY | Mount::NOEXEC | safe,
                "",
            )?;
        } else {
            mount_bind(fd.as_str(), fd.as_str())?;
        }
    }
    unmount("masks", UnmountFlags::DETACH)?;
    fs::remove_dir("masks")
}

// A network namespace alone does not isolate pathname sockets in a shared workspace.
fn restrict_sockets() -> io::Result<()> {
    use libc::{BPF_ABS, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W, sock_filter, sock_fprog};
    let arch = match env::consts::ARCH {
        "aarch64" => 0xc000_00b7,
        "x86_64" => 0xc000_003e,
        _ => return Err(io::Error::other("unsupported seccomp architecture")),
    };
    let load = |k| sock_filter {
        code: (BPF_LD | BPF_W | BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k,
    };
    let equals = |k, jt, jf| sock_filter {
        code: (BPF_JMP | BPF_JEQ | BPF_K) as u16,
        jt,
        jf,
        k,
    };
    let ret = |k| sock_filter {
        code: (BPF_RET | BPF_K) as u16,
        jt: 0,
        jf: 0,
        k,
    };
    let deny = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    // seccomp_data starts with the syscall number followed by the audit architecture.
    let mut code = vec![load(4), equals(arch, 1, 0), ret(deny), load(0)];
    if cfg!(target_arch = "x86_64") {
        code.push(sock_filter {
            code: (BPF_JMP | libc::BPF_JSET | BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: 0x4000_0000,
        }); // x32 ABI
        code.push(ret(deny));
    }
    for nr in [
        libc::SYS_socket,
        libc::SYS_io_uring_setup,
        libc::SYS_ptrace,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_mount_setattr,
        libc::SYS_setns,
        libc::SYS_unshare,
    ] {
        code.push(equals(nr as u32, 0, 1));
        code.push(ret(deny));
    }
    code.push(ret(libc::SECCOMP_RET_ALLOW));
    let filter = sock_fprog {
        len: code.len() as u16,
        filter: code.as_mut_ptr(),
    };
    // SAFETY: the kernel copies this fixed-size program while the vector is alive.
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &filter) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
