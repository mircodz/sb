//go:build linux

package confine

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// dropAllCapabilities removes every Linux capability from the calling thread:
//   - drops each capability from the bounding set (PR_CAPBSET_DROP), so no
//     future execve — even of a setuid/file-cap binary — can regain it (with
//     no_new_privs also set this is airtight),
//   - zeroes the effective, permitted, and inheritable capability sets,
//   - clears the ambient set.
//
// Rationale: the parent sb process may hold cap_bpf/cap_perfmon/cap_net_admin
// (granted via `setcap` for eBPF). Those are for the MONITOR only and must
// never be available to the sandboxed target. After this call the process runs
// with zero capabilities, matching the privilege-separation design.
func dropAllCapabilities() error {
	// 1. Clear the ambient set entirely (best-effort; ambient caps would
	//    otherwise survive execve).
	//    PR_CAP_AMBIENT_CLEAR_ALL = 4.
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		// Not fatal on kernels without ambient caps, but log by returning only
		// if it's a real error other than EINVAL.
		if err != unix.EINVAL {
			return fmt.Errorf("clear ambient caps: %w", err)
		}
	}

	// 2. Drop every capability from the bounding set. CAP_LAST_CAP isn't
	//    exported by x/sys; iterate a generous upper bound and stop on EINVAL.
	for capNum := 0; capNum <= 63; capNum++ {
		err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(capNum), 0, 0, 0)
		if err != nil {
			if err == unix.EINVAL {
				// Past CAP_LAST_CAP — no more capabilities exist.
				break
			}
			// EPERM here would mean we lack CAP_SETPCAP; but as namespace-root
			// in our userns we have it. Treat other errors as fatal.
			return fmt.Errorf("drop bounding cap %d: %w", capNum, err)
		}
	}

	// 3. Zero the effective/permitted/inheritable sets via capset. Use the v3
	//    (64-bit) capability API with two 32-bit dwords, all zeroed.
	hdr := unix.CapUserHeader{
		Version: unix.LINUX_CAPABILITY_VERSION_3,
		Pid:     0, // 0 = calling thread
	}
	var data [2]unix.CapUserData // all fields zero => drop everything
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capset zero: %w", err)
	}
	return nil
}
