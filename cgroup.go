package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// cgroup represents a transient cgroup v2 directory we create to scope a
// sandboxed process tree. Its numeric id is what the eBPF programs filter on.
type cgroup struct {
	path string // e.g. /sys/fs/cgroup/sb/<name>
	id   uint64 // kernel cgroup id (from the dir's inode)
}

const cgroupRoot = "/sys/fs/cgroup"

// baseDir picks where to create our sub-cgroup. If running as root we use the
// root hierarchy; otherwise we use the systemd user-delegated subtree
// (/sys/fs/cgroup/user.slice/user-<uid>.slice/user@<uid>.service), which is
// writable by the user — enabling rootless cgroup creation.
func baseDir() (string, error) {
	if os.Geteuid() == 0 {
		return cgroupRoot, nil
	}
	uid := os.Getuid()
	deleg := filepath.Join(cgroupRoot,
		"user.slice",
		fmt.Sprintf("user-%d.slice", uid),
		fmt.Sprintf("user@%d.service", uid))
	if st, err := os.Stat(deleg); err == nil && st.IsDir() {
		// Confirm it's actually writable by trying to stat controllers.
		if _, err := os.Stat(filepath.Join(deleg, "cgroup.controllers")); err == nil {
			return deleg, nil
		}
	}
	return "", fmt.Errorf("no writable cgroup base: not root and no delegated user cgroup at %s", deleg)
}

// newCgroup creates <base>/sb/<name> and returns a handle including its kernel
// cgroup id. Requires cgroup v2 (unified hierarchy).
func newCgroup(name string) (*cgroup, error) {
	if _, err := os.Stat(filepath.Join(cgroupRoot, "cgroup.controllers")); err != nil {
		return nil, fmt.Errorf("cgroup v2 not mounted at %s: %w", cgroupRoot, err)
	}
	base, err := baseDir()
	if err != nil {
		return nil, err
	}

	path := filepath.Join(base, "sb", name)
	if err := os.MkdirAll(path, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir cgroup %s: %w", path, err)
	}

	id, err := cgroupID(path)
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	return &cgroup{path: path, id: id}, nil
}

// cgroupID returns the kernel cgroup id, which equals the directory's inode
// number under cgroup v2. This is exactly what bpf_get_current_cgroup_id()
// returns, so the two match.
func cgroupID(path string) (uint64, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return 0, fmt.Errorf("stat cgroup %s: %w", path, err)
	}
	return st.Ino, nil
}

// addPID moves a process into the cgroup by writing to cgroup.procs. All
// descendants the process later forks inherit this cgroup automatically.
func (c *cgroup) addPID(pid int) error {
	f := filepath.Join(c.path, "cgroup.procs")
	return os.WriteFile(f, []byte(strconv.Itoa(pid)), 0o644)
}

// remove tears down the cgroup directory. Must be empty (no live procs) first;
// callers should ensure the tree has exited.
func (c *cgroup) remove() error {
	return os.Remove(c.path)
}

// pids returns the pids currently in the cgroup (for cleanup / diagnostics).
func (c *cgroup) pids() []int {
	data, err := os.ReadFile(filepath.Join(c.path, "cgroup.procs"))
	if err != nil {
		return nil
	}
	var out []int
	for _, line := range strings.Fields(string(data)) {
		if p, err := strconv.Atoi(line); err == nil {
			out = append(out, p)
		}
	}
	return out
}
