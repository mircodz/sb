// SPDX-License-Identifier: GPL-2.0
// Network monitor with flow reconstruction.
//
// Correlates a connection across its lifetime using the kernel `struct sock *`
// pointer as the key:
//   tcp_connect  -> insert flow {daddr,dport}, emit "connect" event
//   tcp_sendmsg  -> flow.tx += bytes
//   tcp_recvmsg  -> flow.rx += bytes
//   tcp_close    -> emit "flow" event with totals, delete entry
//
// All filtered to the target tgid. TCP only for now (UDP/DNS is a later pass).
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define AF_INET  2
#define AF_INET6 10

// Per-connection state, keyed by sock pointer.
struct flow {
	__u64 flow_id;    // stable, never-reused id assigned on connect
	__u32 tgid;
	__u16 family;
	__u16 dport;      // host byte order
	__u8  daddr[16];
	__u64 tx;         // bytes handed to socket (payload)
	__u64 rx;         // bytes read from socket (payload)
	char  comm[16];
};

// Event emitted to userspace. `kind` distinguishes connect vs flow-close.
// sock is included as the correlation handle; flow_id is the stable join key.
struct net_event {
	__u8  kind;       // 0 = connect, 1 = flow (close)
	__u8  _pad[7];
	__u64 sock;       // sock pointer as an opaque correlation id
	__u64 flow_id;    // stable id shared across connect/update/close
	__u32 pid;
	__u32 tgid;
	__u16 family;
	__u16 dport;
	__u8  daddr[16];
	__u64 tx;
	__u64 rx;
	char  comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} net_events SEC(".maps");

// sock* -> struct flow
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct flow);
} flows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} net_target_cgroup SEC(".maps");

// Scratch map: tid -> sock*, to carry the recv sock from kprobe entry to
// kretprobe return (tcp_recvmsg's return value is the byte count).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, __u64);
} recv_sk SEC(".maps");

// Global monotonic flow-id counter (single element). Incremented atomically on
// each new connection so every flow gets a unique, never-reused id.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} flow_seq SEC(".maps");

static __always_inline __u64 next_flow_id(void)
{
	__u32 key = 0;
	__u64 *ctr = bpf_map_lookup_elem(&flow_seq, &key);
	if (!ctr)
		return 0;
	return __sync_add_and_fetch(ctr, 1);
}

static __always_inline int in_scope(void)
{
	__u32 key = 0;
	__u64 *want = bpf_map_lookup_elem(&net_target_cgroup, &key);
	return want && *want != 0 && *want == bpf_get_current_cgroup_id();
}

SEC("kprobe/tcp_connect")
int BPF_KPROBE(handle_tcp_connect, struct sock *sk)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = id >> 32;
	if (!in_scope())
		return 0;

	struct flow f = {};
	f.flow_id = next_flow_id();
	f.tgid = tgid;
	f.family = BPF_CORE_READ(sk, __sk_common.skc_family);
	f.dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (f.family == AF_INET) {
		__u32 a4 = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(f.daddr, &a4, sizeof(a4));
	} else if (f.family == AF_INET6) {
		BPF_CORE_READ_INTO(&f.daddr, sk,
			__sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}
	bpf_get_current_comm(&f.comm, sizeof(f.comm));

	__u64 skp = (__u64)sk;
	bpf_map_update_elem(&flows, &skp, &f, BPF_ANY);

	struct net_event *e = bpf_ringbuf_reserve(&net_events, sizeof(*e), 0);
	if (!e)
		return 0;
	e->kind = 0;
	e->sock = skp;
	e->flow_id = f.flow_id;
	e->pid = (__u32)id;
	e->tgid = tgid;
	e->family = f.family;
	e->dport = f.dport;
	__builtin_memcpy(e->daddr, f.daddr, sizeof(e->daddr));
	e->tx = 0;
	e->rx = 0;
	__builtin_memcpy(e->comm, f.comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(handle_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
	__u64 skp = (__u64)sk;
	struct flow *f = bpf_map_lookup_elem(&flows, &skp);
	if (!f)
		return 0; // not a flow we're tracking
	__sync_fetch_and_add(&f->tx, size);
	return 0;
}

// tcp_recvmsg return value is the number of bytes actually received.
SEC("kretprobe/tcp_recvmsg")
int BPF_KRETPROBE(handle_tcp_recvmsg, int ret)
{
	if (ret <= 0)
		return 0;
	// We need the sock pointer, which the kretprobe doesn't give us directly.
	// It was stashed on entry (see handle_tcp_recvmsg_entry).
	__u64 id = bpf_get_current_pid_tgid();
	__u64 *skp = bpf_map_lookup_elem(&recv_sk, &id);
	if (!skp)
		return 0;
	struct flow *f = bpf_map_lookup_elem(&flows, skp);
	if (f)
		__sync_fetch_and_add(&f->rx, (__u64)ret);
	bpf_map_delete_elem(&recv_sk, &id);
	return 0;
}

SEC("kprobe/tcp_recvmsg")
int BPF_KPROBE(handle_tcp_recvmsg_entry, struct sock *sk)
{
	__u64 skp = (__u64)sk;
	if (!bpf_map_lookup_elem(&flows, &skp))
		return 0;
	__u64 id = bpf_get_current_pid_tgid();
	bpf_map_update_elem(&recv_sk, &id, &skp, BPF_ANY);
	return 0;
}

SEC("kprobe/tcp_close")
int BPF_KPROBE(handle_tcp_close, struct sock *sk)
{
	__u64 skp = (__u64)sk;
	struct flow *f = bpf_map_lookup_elem(&flows, &skp);
	if (!f)
		return 0;

	struct net_event *e = bpf_ringbuf_reserve(&net_events, sizeof(*e), 0);
	if (e) {
		e->kind = 1;
		e->sock = skp;
		e->flow_id = f->flow_id;
		e->pid = f->tgid; // best-effort; close may run in a different ctx
		e->tgid = f->tgid;
		e->family = f->family;
		e->dport = f->dport;
		__builtin_memcpy(e->daddr, f->daddr, sizeof(e->daddr));
		e->tx = f->tx;
		e->rx = f->rx;
		__builtin_memcpy(e->comm, f->comm, sizeof(e->comm));
		bpf_ringbuf_submit(e, 0);
	}
	bpf_map_delete_elem(&flows, &skp);
	return 0;
}
