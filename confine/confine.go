// Package confine builds a restricted filesystem view for a child process
// using Linux mount namespaces + bind mounts, implemented natively in Go
// (unshare + pivot_root) with no external dependencies. It is self-contained
// so it can be tested and reused independently.
//
// The model is deny-by-default: the child starts with an empty tmpfs root and
// only the paths in Spec.Mounts are bound back in. Anything not listed does not
// exist to the child.
//
// # Architecture (re-exec pattern)
//
// Creating the namespaces and doing the mounts must happen in the CHILD before
// it execs the target. We split the work:
//
//	Parent:  SysProcAttr() gives Cloneflags (new mount/user/pid/uts/ipc ns) and
//	         the uid/gid mapping. os/exec writes uid_map/gid_map/setgroups for
//	         us — the single fiddliest part — so we don't hand-roll it.
//	Child:   re-execs /proc/self/exe with a sentinel arg; the program calls
//	         MaybeChildSetup() early in main(), which runs Spec.Apply() (mounts
//	         + pivot_root) and then execs the real command.
//
// This keeps ALL the mount logic ours while letting the stdlib handle the
// namespace/uid-map plumbing it already does correctly.
package confine

import (
	"fmt"
	"path/filepath"
)

// Mode is the access mode for a bound path.
type Mode int

const (
	RO Mode = iota // read-only
	RW             // read-write
)

// Mount is a single path made visible inside the sandbox. Src is the host
// path; Dst defaults to Src if empty (paths keep their names inside).
type Mount struct {
	Src  string
	Dst  string
	Mode Mode
}

// Spec describes the desired filesystem view.
type Spec struct {
	Mounts   []Mount  // allow-list of paths (deny-by-default otherwise)
	Tmpfs    []string // fresh empty tmpfs at these paths (e.g. /tmp)
	Proc     bool     // mount a fresh /proc (default true via NewSpec)
	Dev      bool     // provide a minimal /dev (default true via NewSpec)
	ShareNet bool     // keep host network namespace (true = don't isolate net)
	Hostname string   // optional hostname inside the sandbox

	// Seccomp, if non-nil, installs a syscall filter in the child just before
	// exec (after no_new_privs). Carried to the child via the JSON payload.
	Seccomp *SeccompPolicy
}

// NewSpec returns a Spec with sensible defaults: fresh /proc and /dev, network
// shared (so eBPF network monitoring keeps working — net isolation is a
// separate concern).
func NewSpec() *Spec {
	return &Spec{Proc: true, Dev: true, ShareNet: true}
}

// AddMount appends an allow-list entry, resolving Src to an absolute path and
// defaulting Dst to the same path.
func (s *Spec) AddMount(src string, mode Mode) error {
	abs, err := filepath.Abs(src)
	if err != nil {
		return fmt.Errorf("resolve %q: %w", src, err)
	}
	s.Mounts = append(s.Mounts, Mount{Src: abs, Dst: abs, Mode: mode})
	return nil
}

// AddTmpfs registers a tmpfs mountpoint.
func (s *Spec) AddTmpfs(path string) {
	s.Tmpfs = append(s.Tmpfs, path)
}
