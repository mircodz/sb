package main

// Minimal x86_64 syscall number → name table for the most common syscalls.
// Unknown numbers fall back to "sys_<nr>". This is intentionally partial;
// swap in a generated full table later if you want complete coverage.
var syscallNames = map[uint64]string{
	0:   "read",
	1:   "write",
	2:   "open",
	3:   "close",
	4:   "stat",
	5:   "fstat",
	6:   "lstat",
	7:   "poll",
	8:   "lseek",
	9:   "mmap",
	10:  "mprotect",
	11:  "munmap",
	12:  "brk",
	13:  "rt_sigaction",
	14:  "rt_sigprocmask",
	16:  "ioctl",
	17:  "pread64",
	18:  "pwrite64",
	19:  "readv",
	20:  "writev",
	21:  "access",
	22:  "pipe",
	23:  "select",
	24:  "sched_yield",
	25:  "mremap",
	28:  "madvise",
	35:  "nanosleep",
	32:  "dup",
	33:  "dup2",
	39:  "getpid",
	41:  "socket",
	42:  "connect",
	43:  "accept",
	44:  "sendto",
	45:  "recvfrom",
	46:  "sendmsg",
	47:  "recvmsg",
	49:  "bind",
	50:  "listen",
	56:  "clone",
	57:  "fork",
	58:  "vfork",
	59:  "execve",
	60:  "exit",
	61:  "wait4",
	62:  "kill",
	63:  "uname",
	72:  "fcntl",
	78:  "getdents",
	79:  "getcwd",
	80:  "chdir",
	82:  "rename",
	83:  "mkdir",
	84:  "rmdir",
	85:  "creat",
	86:  "link",
	87:  "unlink",
	89:  "readlink",
	90:  "chmod",
	92:  "chown",
	96:  "gettimeofday",
	102: "getuid",
	104: "getgid",
	105: "setuid",
	107: "geteuid",
	108: "getegid",
	137: "statfs",
	157: "prctl",
	158: "arch_prctl",
	202: "futex",
	217: "getdents64",
	218: "set_tid_address",
	228: "clock_gettime",
	231: "exit_group",
	232: "epoll_wait",
	233: "epoll_ctl",
	257: "openat",
	262: "newfstatat",
	263: "unlinkat",
	269: "faccessat",
	273: "set_robust_list",
	281: "epoll_pwait",
	291: "epoll_create1",
	302: "prlimit64",
	318: "getrandom",
	332: "statx",
	435: "clone3",
	439: "faccessat2",
}

func syscallName(nr uint64) string {
	if n, ok := syscallNames[nr]; ok {
		return n
	}
	return "sys_" + itoa(nr)
}

// syscallNumber resolves a syscall name to its x86_64 number using the reverse
// of the syscallNames table. Returns (nr, true) on success.
func syscallNumber(name string) (uint32, bool) {
	for nr, n := range syscallNames {
		if n == name {
			return uint32(nr), true
		}
	}
	return 0, false
}

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
