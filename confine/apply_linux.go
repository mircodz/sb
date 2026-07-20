//go:build linux

package confine

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// specEnvVar carries the serialized Spec from parent to the re-exec'd child.
const specEnvVar = "SB_CONFINE_SPEC"

// Start launches `command` inside a fresh set of namespaces with the sandbox
// filesystem view. It returns a configured *exec.Cmd-like via os.StartProcess?
// No — we return an *os.Process-free design: callers use PrepareCmd instead.
//
// See PrepareCmd (parent side) and MaybeChildSetup (child side).

// PrepareCmd configures a re-exec of the current binary (/proc/self/exe) that
// will, in the child, apply this Spec and then exec `command`. The caller gets
// back the argv/env/SysProcAttr pieces to run however they like (e.g. so they
// can add a cgroup fd). It does NOT start the process.
//
// Prepared holds everything needed to launch the confine child. The caller
// runs Path with Args/Env/SysProcAttr (may add e.g. a cgroup fd to SysProcAttr
// first), and MUST call Cleanup after the process exits to remove any temp
// re-exec copy.
type Prepared struct {
	Path        string
	Args        []string
	Env         []string
	SysProcAttr *syscall.SysProcAttr
	Cleanup     func()
}

// PrepareCmd configures a re-exec of this binary that will, in the child,
// apply this Spec and then exec `command`. It does NOT start the process.
func (s *Spec) PrepareCmd(command []string) (*Prepared, error) {
	if len(command) == 0 {
		return nil, fmt.Errorf("confine: empty command")
	}
	blob, err := json.Marshal(childPayload{Spec: *s, Command: command, Cwd: cwdOrEmpty()})
	if err != nil {
		return nil, err
	}

	// Determine which binary the child re-execs. If our own binary carries
	// file capabilities (setcap), the kernel refuses to execve it into a new
	// user namespace (EPERM) — so we re-exec a cap-less COPY instead. The
	// parent keeps its caps (for eBPF); the sandboxed child never needs them.
	self, cleanup, err := reexecTarget()
	if err != nil {
		return nil, err
	}

	// argv[0] is a sentinel so MaybeChildSetup knows to take over.
	argv := []string{"sb-confine-child"}
	env := append(os.Environ(), specEnvVar+"="+string(blob))

	cloneFlags := uintptr(unix.CLONE_NEWNS |
		unix.CLONE_NEWUSER |
		unix.CLONE_NEWPID |
		unix.CLONE_NEWUTS |
		unix.CLONE_NEWIPC)
	if !s.ShareNet {
		cloneFlags |= unix.CLONE_NEWNET
	}

	// Map the REAL invoking user to root inside the new user namespace. Under
	// sudo, os.Getuid() is 0, but the files we bind (e.g. the user's home dir,
	// often 0700) are owned by the original user. Being namespace-root only
	// grants DAC override over uids MAPPED into the namespace, so we must map
	// the invoking user's uid/gid (from SUDO_UID/SUDO_GID when present) —
	// otherwise their home dir appears owned by an unmapped uid and traversal
	// is denied. os/exec writes uid_map/gid_map/setgroups in the correct order.
	hostUID, hostGID := invokingIDs()
	spa := &syscall.SysProcAttr{
		Cloneflags: cloneFlags,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: hostUID, Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: hostGID, Size: 1},
		},
		GidMappingsEnableSetgroups: false,
	}
	return &Prepared{
		Path:        self,
		Args:        argv,
		Env:         env,
		SysProcAttr: spa,
		Cleanup:     cleanup,
	}, nil
}

// childPayload is the JSON blob passed from parent to re-exec'd child.
type childPayload struct {
	Spec    Spec     `json:"spec"`
	Command []string `json:"command"`
	Cwd     string   `json:"cwd"` // working dir to restore inside the sandbox
}

// cwdOrEmpty returns the current working directory, or "" if unavailable.
func cwdOrEmpty() string {
	d, err := os.Getwd()
	if err != nil {
		return ""
	}
	return d
}

// invokingIDs returns the uid/gid of the user who actually invoked the tool.
// Under sudo the process runs as uid 0 but SUDO_UID/SUDO_GID name the real
// user; we map that user so their (often 0700) home dir stays accessible
// inside the user namespace. Without sudo it's just the current uid/gid.
func invokingIDs() (int, int) {
	uid, gid := os.Getuid(), os.Getgid()
	if s := os.Getenv("SUDO_UID"); s != "" {
		if v, err := strconv.Atoi(s); err == nil {
			uid = v
		}
	}
	if s := os.Getenv("SUDO_GID"); s != "" {
		if v, err := strconv.Atoi(s); err == nil {
			gid = v
		}
	}
	return uid, gid
}

// reexecTarget returns the path to re-exec for the confine child. If the
// running binary has file capabilities (which block execve into a new user
// namespace), it returns a path to a cap-less copy plus a cleanup func;
// otherwise it returns /proc/self/exe and a no-op cleanup.
func reexecTarget() (string, func(), error) {
	self, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return "", nil, fmt.Errorf("confine: readlink self: %w", err)
	}
	hasCaps, err := hasFileCaps("/proc/self/exe")
	if err != nil {
		// If we can't tell, be safe and make a copy.
		hasCaps = true
	}
	if !hasCaps {
		return self, func() {}, nil
	}

	// Copy the binary to a cap-less temp file. A plain copy does not carry the
	// source's security.capability xattr, so the copy has no file caps.
	src, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", nil, fmt.Errorf("confine: open self: %w", err)
	}
	defer src.Close()

	tmp, err := os.CreateTemp("", ".sb-reexec-*")
	if err != nil {
		return "", nil, fmt.Errorf("confine: create reexec copy: %w", err)
	}
	if _, err := io.Copy(tmp, src); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", nil, fmt.Errorf("confine: copy binary: %w", err)
	}
	if err := tmp.Chmod(0o700); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", nil, fmt.Errorf("confine: chmod reexec copy: %w", err)
	}
	name := tmp.Name()
	tmp.Close()
	return name, func() { os.Remove(name) }, nil
}

// hasFileCaps reports whether the file at path carries a security.capability
// xattr (i.e. was given file capabilities via setcap).
func hasFileCaps(path string) (bool, error) {
	buf := make([]byte, 256)
	sz, err := unix.Getxattr(path, "security.capability", buf)
	if err != nil {
		if err == unix.ENODATA || err == unix.ENOTSUP {
			return false, nil
		}
		return false, err
	}
	return sz > 0, nil
}

// MaybeChildSetup must be called at the very start of main(). If the process
// is a confine child (detected via the spec env var), it applies the sandbox
// and execs the real command — this function never returns in that case. In a
// normal process it returns immediately and does nothing.
func MaybeChildSetup() {
	blob := os.Getenv(specEnvVar)
	if blob == "" {
		return // normal process
	}
	// Prevent inheritance into the final command.
	_ = os.Unsetenv(specEnvVar)

	var p childPayload
	if err := json.Unmarshal([]byte(blob), &p); err != nil {
		fatalChild("decode spec", err)
	}
	if err := p.Spec.apply(); err != nil {
		fatalChild("apply sandbox", err)
	}

	// Restore the original working directory inside the sandbox (pivot_root
	// left us at "/"). Falls back to "/" if that path wasn't bound in.
	if p.Cwd != "" {
		if err := unix.Chdir(p.Cwd); err != nil {
			fmt.Fprintf(os.Stderr, "confine: cwd %s unavailable in sandbox, using /\n", p.Cwd)
			_ = unix.Chdir("/")
		}
	}

	// Harden before handing control to the target:
	// 1. no_new_privs — a setuid/setcap binary bound into the sandbox can no
	//    longer gain privilege via exec. Also required for unprivileged seccomp.
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		fatalChild("set no_new_privs", err)
	}
	// 2. Close any inherited fds above stdio, so the target cannot openat()
	//    through a host directory fd we forgot to close and escape the mount
	//    view. CLOEXEC would be cleaner per-fd, but a range close is a robust
	//    backstop right before exec.
	closeInheritedFDs()

	// 3. Drop ALL capabilities and lock the bounding set. The parent may carry
	//    cap_bpf/cap_perfmon/cap_net_admin (via setcap) for eBPF; those must
	//    NOT reach the sandboxed target. We clear the bounding set (so no exec
	//    can ever regain a cap) and zero the effective/permitted/inheritable
	//    sets. With no_new_privs already set, this is irreversible.
	if err := dropAllCapabilities(); err != nil {
		fatalChild("drop capabilities", err)
	}

	// 4. Install the seccomp syscall filter LAST (after no_new_privs + cap
	//    drop, and after all our own privileged mount/setup syscalls are done —
	//    so the filter can restrict the target without blocking our setup).
	//    The filter is inherited across the exec and can only be tightened.
	if p.Spec.Seccomp != nil {
		if err := p.Spec.Seccomp.apply(); err != nil {
			fatalChild("apply seccomp", err)
		}
	}

	// exec the real command; on success this replaces the process image.
	path, err := findExec(p.Command[0])
	if err != nil {
		fatalChild("resolve command", err)
	}
	if err := unix.Exec(path, p.Command, os.Environ()); err != nil {
		fatalChild("exec", err)
	}
}

// apply performs the mount setup inside the child. Order matters — see inline
// notes. On return, the process sees only the sandbox filesystem.
func (s *Spec) apply() error {
	// 1. Make the whole mount tree private & recursive so nothing we do
	//    propagates back to the host mount namespace. This is critical: skip
	//    it and bind mounts can leak to the host.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make-rprivate /: %w", err)
	}

	// 2. Build a fresh root as a tmpfs. pivot_root requires the new root to be
	//    a mount point, so a tmpfs mount is the cleanest way to get one.
	//    MkdirTemp gives an unpredictable, 0700, exclusive dir — this defeats
	//    the shared-/tmp symlink pre-creation race (a host attacker cannot
	//    guess or pre-own the path).
	newroot, err := os.MkdirTemp("", ".sb-root-*")
	if err != nil {
		return fmt.Errorf("mkdtemp newroot: %w", err)
	}
	if err := unix.Mount("tmpfs", newroot, "tmpfs", unix.MS_NODEV|unix.MS_NOSUID, "mode=0755"); err != nil {
		return fmt.Errorf("mount tmpfs newroot: %w", err)
	}

	// 3. tmpfs mounts FIRST (fresh scratch dirs like /tmp) so that any binds
	//    whose target lives under a tmpfs land on top of it rather than being
	//    shadowed by a later tmpfs mount.
	for _, t := range s.Tmpfs {
		target := filepath.Join(newroot, t)
		if err := os.MkdirAll(target, 0o1777); err != nil {
			return fmt.Errorf("mkdir tmpfs %s: %w", t, err)
		}
		if err := unix.Mount("tmpfs", target, "tmpfs", 0, "mode=1777"); err != nil {
			return fmt.Errorf("mount tmpfs %s: %w", t, err)
		}
	}

	// 4. Bind the allow-listed paths into the new root (on top of any tmpfs).
	for _, m := range s.Mounts {
		dst := m.Dst
		if dst == "" {
			dst = m.Src
		}
		if err := bindInto(newroot, m.Src, dst, m.Mode == RO); err != nil {
			return err
		}
	}

	// 5. /dev — minimal set of device nodes. In a user namespace we can't
	//    mknod, so we bind-mount the host's nodes onto a tmpfs. Done before
	//    /proc so /dev/null exists for masking /proc files.
	if s.Dev {
		if err := setupDev(newroot); err != nil {
			return err
		}
	}

	// 6. /proc — a fresh procfs bound to the new PID namespace. Must be done
	//    after unshare(CLONE_NEWPID) (parent set that flag), so the child sees
	//    its own PID view. Then mask sensitive kernel surfaces.
	if s.Proc {
		target := filepath.Join(newroot, "proc")
		if err := os.MkdirAll(target, 0o555); err != nil {
			return fmt.Errorf("mkdir /proc: %w", err)
		}
		if err := unix.Mount("proc", target, "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
			return fmt.Errorf("mount /proc: %w", err)
		}
		if err := maskProc(target); err != nil {
			return err
		}
	}

	// 7. Hostname.
	if s.Hostname != "" {
		if err := unix.Sethostname([]byte(s.Hostname)); err != nil {
			return fmt.Errorf("sethostname: %w", err)
		}
	}

	// 8. pivot_root: swap the new root in and detach the old one.
	return pivot(newroot)
}

// bindInto bind-mounts host `src` to `newroot/dst`, creating the target and
// applying read-only as a second remount step when ro is set.
//
// TOCTOU hardening: we open `src` once with O_PATH|O_NOFOLLOW-style resolution
// and mount from /proc/self/fd/N, so a symlink swap between check and mount
// cannot redirect the source. The target is created under newroot (which is a
// private tmpfs we just made), so target-side traversal stays contained.
func bindInto(newroot, src, dst string, ro bool) error {
	// Pin the source by fd so the path can't be swapped under us.
	srcFD, err := unix.Open(src, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		if err == unix.ENOENT {
			// Source doesn't exist on this host; skip rather than fail so a
			// portable config can list optional paths (e.g. /sbin, ca dirs).
			fmt.Fprintf(os.Stderr, "confine: skip missing bind src %s\n", src)
			return nil
		}
		return fmt.Errorf("open bind src %s: %w", src, err)
	}
	defer unix.Close(srcFD)

	var st unix.Stat_t
	if err := unix.Fstat(srcFD, &st); err != nil {
		return fmt.Errorf("fstat bind src %s: %w", src, err)
	}
	isDir := (st.Mode & unix.S_IFMT) == unix.S_IFDIR

	target := filepath.Join(newroot, dst)
	if isDir {
		if err := os.MkdirAll(target, 0o755); err != nil {
			return fmt.Errorf("mkdir bind target %s: %w", target, err)
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return fmt.Errorf("mkdir bind parent %s: %w", target, err)
		}
		f, err := os.OpenFile(target, os.O_CREATE, 0o644)
		if err != nil {
			return fmt.Errorf("touch bind target %s: %w", target, err)
		}
		f.Close()
	}

	// Mount from the pinned fd via magic-link, not the raw path.
	srcRef := fmt.Sprintf("/proc/self/fd/%d", srcFD)
	if err := unix.Mount(srcRef, target, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("bind %s -> %s: %w", src, target, err)
	}
	if ro {
		// Read-only bind is a two-step: bind, then remount RO. Inside a user
		// namespace the kernel requires that a remount preserve any flags the
		// underlying superblock has "locked" (e.g. nodev/nosuid/noexec on the
		// original mount). We read those back from statfs and OR them in, else
		// the remount fails with EPERM.
		var st unix.Statfs_t
		if err := unix.Statfs(target, &st); err != nil {
			return fmt.Errorf("statfs %s: %w", target, err)
		}
		flags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY)
		if st.Flags&unix.MS_NODEV != 0 {
			flags |= unix.MS_NODEV
		}
		if st.Flags&unix.MS_NOSUID != 0 {
			flags |= unix.MS_NOSUID
		}
		if st.Flags&unix.MS_NOEXEC != 0 {
			flags |= unix.MS_NOEXEC
		}
		if st.Flags&unix.MS_NOATIME != 0 {
			flags |= unix.MS_NOATIME
		}
		if st.Flags&unix.MS_NODIRATIME != 0 {
			flags |= unix.MS_NODIRATIME
		}
		if st.Flags&unix.MS_RELATIME != 0 {
			flags |= unix.MS_RELATIME
		}
		if err := unix.Mount("", target, "", flags, ""); err != nil {
			return fmt.Errorf("remount ro %s: %w", target, err)
		}
	}
	return nil
}

// setupDev provides a minimal /dev: a tmpfs with the essential character
// devices bind-mounted from the host.
func setupDev(newroot string) error {
	dev := filepath.Join(newroot, "dev")
	if err := os.MkdirAll(dev, 0o755); err != nil {
		return fmt.Errorf("mkdir /dev: %w", err)
	}
	if err := unix.Mount("tmpfs", dev, "tmpfs", 0, "mode=0755"); err != nil {
		return fmt.Errorf("mount /dev tmpfs: %w", err)
	}
	for _, node := range []string{"null", "zero", "full", "random", "urandom", "tty"} {
		src := "/dev/" + node
		if _, err := os.Stat(src); err != nil {
			continue // host lacks it; skip
		}
		dst := filepath.Join(dev, node)
		f, err := os.OpenFile(dst, os.O_CREATE, 0o666)
		if err != nil {
			return fmt.Errorf("touch /dev/%s: %w", node, err)
		}
		f.Close()
		if err := unix.Mount(src, dst, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind /dev/%s: %w", node, err)
		}
	}
	return nil
}

// pivot performs pivot_root(newroot, newroot/oldroot), then detaches the old
// root. Preconditions the kernel enforces: newroot must be a mount point and
// must not be the current root; put_old must be under newroot.
func pivot(newroot string) error {
	oldrel := ".oldroot"
	oldabs := filepath.Join(newroot, oldrel)
	if err := os.MkdirAll(oldabs, 0o755); err != nil {
		return fmt.Errorf("mkdir put_old: %w", err)
	}

	if err := unix.PivotRoot(newroot, oldabs); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	// Now "/" is newroot and the old root is at "/.oldroot".
	if err := unix.Chdir("/"); err != nil {
		return fmt.Errorf("chdir /: %w", err)
	}
	// Detach the old root so the host filesystem is no longer reachable.
	if err := unix.Unmount("/"+oldrel, unix.MNT_DETACH); err != nil {
		return fmt.Errorf("detach old root: %w", err)
	}
	if err := os.Remove("/" + oldrel); err != nil {
		// non-fatal: dir is empty tmpfs entry
		_ = err
	}
	return nil
}

// findExec resolves a command name to an absolute path using PATH, or returns
// it as-is if it already contains a slash.
func findExec(name string) (string, error) {
	if filepath.Base(name) != name {
		return name, nil
	}
	return exec.LookPath(name)
}

func fatalChild(msg string, err error) {
	fmt.Fprintf(os.Stderr, "confine child: %s: %v\n", msg, err)
	os.Exit(127)
}

// closeInheritedFDs closes every file descriptor above stderr (fd 2) just
// before exec, preventing the target from inheriting a host fd (e.g. an open
// directory) that could be used to escape the mount namespace via openat/
// /proc/self/fd. Uses close_range where available, falling back to a loop.
func closeInheritedFDs() {
	const first = 3
	// Try the fast, complete syscall first (Linux 5.9+).
	if err := unix.CloseRange(first, ^uint(0), 0); err == nil {
		return
	}
	// Fallback: close a reasonable range based on the fd limit.
	max := 4096
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err == nil && rl.Cur > 0 && rl.Cur < 1<<20 {
		max = int(rl.Cur)
	}
	for fd := first; fd < max; fd++ {
		unix.Close(fd)
	}
}

// maskProc read-only-binds or covers sensitive kernel surfaces under a freshly
// mounted /proc, matching what runc/bwrap do, so the sandbox can't write to
// e.g. /proc/sysrq-trigger or read /proc/kcore.
func maskProc(procDir string) error {
	// Cover these with a bind of an empty read-only file/dir (over-mount) so
	// they cannot be read or written.
	overlays := []string{
		"sysrq-trigger",
		"kcore",
		"kallsyms",
		"acpi",
		"keys",
		"timer_list",
	}
	// Mount an empty tmpfs to source read-only masks from.
	for _, name := range overlays {
		target := filepath.Join(procDir, name)
		fi, err := os.Stat(target)
		if err != nil {
			continue // not present on this kernel
		}
		if fi.IsDir() {
			// bind an empty read-only tmpfs over the dir
			if err := unix.Mount("tmpfs", target, "tmpfs", unix.MS_RDONLY, "mode=0000"); err != nil {
				return fmt.Errorf("mask /proc/%s: %w", name, err)
			}
			continue
		}
		// For files, bind /dev/null over them (unreadable content).
		if err := unix.Mount("/dev/null", target, "", unix.MS_BIND, ""); err != nil {
			// best-effort; /dev/null may not be present yet in newroot ordering
			_ = err
		}
	}
	// Make /proc/sys read-only so kernel tunables can't be changed.
	sys := filepath.Join(procDir, "sys")
	if _, err := os.Stat(sys); err == nil {
		if err := unix.Mount(sys, sys, "", unix.MS_BIND|unix.MS_REC, ""); err == nil {
			_ = unix.Mount("", sys, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, "")
		}
	}
	return nil
}
