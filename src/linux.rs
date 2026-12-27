use std::ffi::OsString;
use std::os::fd::AsRawFd;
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

pub fn run(workspace: &Path, command: &[OsString]) -> io::Result<ExitStatus> {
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
    // A bind source must belong to this mount namespace. Pin it before hiding /tmp.
    let work = openat2(
        CWD,
        workspace,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    setup_root(&format!("/proc/self/fd/{}", work.as_raw_fd()))
        .map_err(|e| io::Error::other(format!("building private root: {e}")))?;
    drop(work);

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
    Command::new(&command[0])
        .args(&command[1..])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/home")
        .env("TMPDIR", "/tmp")
        .status()
}

fn setup_root(work: &str) -> io::Result<()> {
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
    for dir in ["dev", "workspace", "home", "tmp"] {
        fs::create_dir(dir)?;
    }
    fs::File::create("dev/null")?;
    mount_bind("/dev/null", "dev/null").map_err(at("dev/null"))?;
    mount_bind(work, "workspace").map_err(at("workspace bind"))?;
    mount_remount("workspace", Mount::BIND | safe, "").map_err(at("workspace flags"))?;

    // Stack the old root on the new one, detach it and discard the old cwd.
    pivot_root(".", ".").map_err(at("pivot_root"))?;
    unmount(".", UnmountFlags::DETACH).map_err(at("detach"))?;
    env::set_current_dir("/workspace")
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
