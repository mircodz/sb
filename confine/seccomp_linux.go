//go:build linux

package confine

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// SeccompMode selects the default action for syscalls not explicitly listed.
type SeccompMode int

const (
	// DefaultAllow: allow everything except the Deny list (denylist mode).
	DefaultAllow SeccompMode = iota
	// DefaultDeny: deny everything except the Allow list (allowlist mode).
	DefaultDeny
)

// Violation is what happens when a filtered syscall is invoked.
type Violation int

const (
	ViolationErrno Violation = iota // return EPERM
	ViolationKill                   // kill the process (SIGSYS)
	ViolationLog                    // log-only (allow but audit-logged)
)

// SeccompPolicy describes a syscall filter. Syscalls are given by NUMBER (the
// caller resolves names → numbers, since that table is arch-specific and we
// already maintain one in the sb package).
type SeccompPolicy struct {
	Mode      SeccompMode `json:"mode"`
	Syscalls  []uint32    `json:"syscalls"` // Deny set (DefaultAllow) or Allow set (DefaultDeny)
	Violation Violation   `json:"violation"`
}

// classic-BPF instruction (struct sock_filter). Mirrors linux/filter.h.
type sockFilter struct {
	code uint16
	jt   uint8
	jf   uint8
	k    uint32
}

type sockFprog struct {
	length uint16
	_      [6]byte // padding to 8-byte align filter pointer on amd64
	filter *sockFilter
}

// BPF opcodes / seccomp constants we need.
const (
	bpfLD   = 0x00
	bpfW    = 0x00
	bpfABS  = 0x20
	bpfJMP  = 0x05
	bpfJEQ  = 0x10
	bpfK    = 0x00
	bpfRET  = 0x06

	// offsetof(struct seccomp_data, nr) == 0; arch is at offset 4.
	sdNROffset   = 0
	sdArchOffset = 4

	auditArchX8664 = 0xC000003E // AUDIT_ARCH_X86_64

	secRetAllow    = 0x7fff0000
	secRetErrno    = 0x00050000 // SECCOMP_RET_ERRNO | (errno in low 16 bits)
	secRetKill     = 0x00000000 // SECCOMP_RET_KILL_THREAD
	secRetLog      = 0x7ffc0000 // SECCOMP_RET_LOG
	errnoEPERM     = 1
)

// buildFilter assembles the classic-BPF program implementing the policy.
//
// Structure:
//  1. load arch; if != x86_64 -> KILL (blocks arch-confusion bypasses)
//  2. load syscall nr
//  3. for each listed syscall: JEQ nr -> (allow|violation)
//  4. fall-through -> default action
func (p *SeccompPolicy) buildFilter() []sockFilter {
	var f []sockFilter

	// Return action for a "listed" syscall and for the "default".
	var listedRet, defaultRet uint32
	switch p.Mode {
	case DefaultDeny:
		// Allowlist: listed syscalls are allowed; everything else -> violation.
		listedRet = secRetAllow
		defaultRet = violationRet(p.Violation)
	default: // DefaultAllow
		// Denylist: listed syscalls -> violation; everything else allowed.
		listedRet = violationRet(p.Violation)
		defaultRet = secRetAllow
	}

	// 1. Validate arch.
	f = append(f, sockFilter{code: bpfLD | bpfW | bpfABS, k: sdArchOffset})
	// if arch == x86_64 skip the kill (jt=1), else fall to kill (jf=0).
	f = append(f, sockFilter{code: bpfJMP | bpfJEQ | bpfK, jt: 1, jf: 0, k: auditArchX8664})
	f = append(f, sockFilter{code: bpfRET | bpfK, k: secRetKill})

	// 2. Load syscall number.
	f = append(f, sockFilter{code: bpfLD | bpfW | bpfABS, k: sdNROffset})

	// 3. One compare per listed syscall. Layout after the compares is:
	//        [defaultRet][listedRet]
	//    For compare i: on MATCH jump forward past the remaining (n-1-i)
	//    compares AND past defaultRet (1) to reach listedRet → jt = n-i.
	//    On NO-MATCH fall through (jf=0) to the next compare; after the last
	//    compare, fall-through lands on defaultRet.
	n := len(p.Syscalls)
	for i, nr := range p.Syscalls {
		jt := uint8(n - i) // skip remaining compares + defaultRet → listedRet
		f = append(f, sockFilter{code: bpfJMP | bpfJEQ | bpfK, jt: jt, jf: 0, k: nr})
	}
	// default return (no syscall matched), then listed return (a syscall did).
	f = append(f, sockFilter{code: bpfRET | bpfK, k: defaultRet})
	f = append(f, sockFilter{code: bpfRET | bpfK, k: listedRet})

	return f
}

func violationRet(v Violation) uint32 {
	switch v {
	case ViolationKill:
		return secRetKill
	case ViolationLog:
		return secRetLog
	default:
		return secRetErrno | errnoEPERM
	}
}

// applySeccomp installs the filter on the calling thread via the seccomp(2)
// syscall. Requires no_new_privs to already be set (unprivileged seccomp).
func (p *SeccompPolicy) apply() error {
	if len(p.Syscalls) == 0 && p.Mode == DefaultAllow {
		return nil // nothing to filter
	}
	filter := p.buildFilter()
	prog := sockFprog{
		length: uint16(len(filter)),
		filter: &filter[0],
	}
	// seccomp(SECCOMP_SET_MODE_FILTER, 0, &prog)
	const seccompSetModeFilter = 1
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, seccompSetModeFilter, 0,
		uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return fmt.Errorf("seccomp(SET_MODE_FILTER): %w", errno)
	}
	return nil
}
