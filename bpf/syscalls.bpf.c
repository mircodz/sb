// SPDX-License-Identifier: GPL-2.0
// Syscall monitor: emits {pid, tgid, syscall_nr, comm} to a ring buffer
// on every syscall entry, filtered to a target tgid (process group).
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

struct syscall_event {
	__u32 pid;   // thread id  (kernel "pid")
	__u32 tgid;  // process id (kernel "tgid")
	__u64 nr;    // syscall number
	char comm[16];
};

// Ring buffer for streaming events to userspace.
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24); // 16 MiB
} events SEC(".maps");

// Target cgroup id to filter on. 0 == match nothing (set from userspace).
// Every descendant of the launched process inherits the cgroup, so filtering
// by cgroup id captures the whole process tree automatically.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} target_cgroup SEC(".maps");

// Raw tracepoint on sys_enter. Unlike SEC("tracepoint/...") which requires
// reading the event id from /sys/kernel/tracing (root-only, mode 0700), a raw
// tracepoint attaches directly via bpf(BPF_RAW_TRACEPOINT_OPEN), so file
// capabilities (cap_bpf/cap_perfmon) are sufficient — no tracefs, no root.
//
// The raw sys_enter context is `struct bpf_raw_tracepoint_args` where:
//   args[0] = struct pt_regs *  (the syscall's register state)
//   args[1] = long             (the syscall number)
SEC("raw_tracepoint/sys_enter")
int handle_sys_enter(struct bpf_raw_tracepoint_args *ctx)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = id >> 32;
	__u32 pid = (__u32)id;

	__u32 key = 0;
	__u64 *want = bpf_map_lookup_elem(&target_cgroup, &key);
	if (!want || *want == 0 || *want != bpf_get_current_cgroup_id())
		return 0;

	struct syscall_event *e =
		bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	e->pid = pid;
	e->tgid = tgid;
	e->nr = (__u64)ctx->args[1]; // syscall number
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	bpf_ringbuf_submit(e, 0);
	return 0;
}
