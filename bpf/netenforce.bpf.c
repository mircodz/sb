// SPDX-License-Identifier: GPL-2.0
// Network enforcement: cgroup/connect hooks that allow or deny outbound
// connections by destination IP:port against a CIDR allowlist.
//
// Attached to the sandbox cgroup (same one used for monitoring), so it covers
// the whole process tree. Runs in the PARENT's privilege context
// (cap_net_admin); the sandboxed child needs no privilege.
//
// Return value convention for cgroup/connect: 1 = allow, 0 = block (the
// connect() syscall then fails with EPERM).
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define MAX_PORTS 16

// Value stored per CIDR: the set of allowed ports. ports[0] == 0 means "any
// port". Otherwise it is a list of allowed ports (host byte order), terminated
// by a 0 entry (or full).
struct portset {
	__u16 ports[MAX_PORTS];
};

// LPM trie key for IPv4: prefixlen (in bits) + 4-byte address.
struct lpm_v4_key {
	__u32 prefixlen;
	__u8  addr[4];
};

// LPM trie key for IPv6: prefixlen + 16-byte address.
struct lpm_v6_key {
	__u32 prefixlen;
	__u8  addr[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1024);
	__type(key, struct lpm_v4_key);
	__type(value, struct portset);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} allow_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1024);
	__type(key, struct lpm_v6_key);
	__type(value, struct portset);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} allow_v6 SEC(".maps");

// Enforcement config (single entry, key 0):
//   default_allow: 1 = allow-by-default (allowlist acts as a denylist-less
//   pass), 0 = deny-by-default (only allowlisted dsts permitted).
//   enabled: 0 = enforcement off (always allow) — lets us load the program
//   but keep monitoring-only behavior until a policy is set.
struct netcfg {
	__u8  enabled;
	__u8  default_allow;
	__u16 dns_redirect_port;   // host byte order; 0 = no DNS redirect
	__u16 https_redirect_port; // host byte order; 0 = no HTTPS redirect
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct netcfg);
} net_cfg SEC(".maps");

static __always_inline int port_allowed(struct portset *ps, __u16 port)
{
	if (ps->ports[0] == 0)
		return 1; // any port
	for (int i = 0; i < MAX_PORTS; i++) {
		if (ps->ports[i] == 0)
			return 0; // end of list, not found
		if (ps->ports[i] == port)
			return 1;
	}
	return 0;
}

static __always_inline int decide_v4(__u32 daddr_be, __u16 dport)
{
	__u32 key0 = 0;
	struct netcfg *cfg = bpf_map_lookup_elem(&net_cfg, &key0);
	if (!cfg || !cfg->enabled)
		return 1; // enforcement disabled -> allow (monitoring only)

	struct lpm_v4_key k = {};
	k.prefixlen = 32;
	__builtin_memcpy(k.addr, &daddr_be, 4);

	struct portset *ps = bpf_map_lookup_elem(&allow_v4, &k);
	if (ps && port_allowed(ps, dport))
		return 1; // explicitly allowed
	if (cfg->default_allow)
		return 1; // allow-by-default
	return 0;     // deny-by-default and not allowlisted
}

static __always_inline int decide_v6(__u8 daddr[16], __u16 dport)
{
	__u32 key0 = 0;
	struct netcfg *cfg = bpf_map_lookup_elem(&net_cfg, &key0);
	if (!cfg || !cfg->enabled)
		return 1;

	struct lpm_v6_key k = {};
	k.prefixlen = 128;
	__builtin_memcpy(k.addr, daddr, 16);

	struct portset *ps = bpf_map_lookup_elem(&allow_v6, &k);
	if (ps && port_allowed(ps, dport))
		return 1;
	if (cfg->default_allow)
		return 1;
	return 0;
}

SEC("cgroup/connect4")
int connect4(struct bpf_sock_addr *ctx)
{
	__u16 dport = bpf_ntohs(ctx->user_port);

	// DNS redirect: send any :53 traffic from this cgroup to our per-sandbox
	// proxy on 127.0.0.1:<port>. Because the program is attached to the
	// sandbox cgroup, this only affects the sandboxed tree — the host and
	// other sandboxes are untouched, enabling parallel sandboxes each with
	// their own proxy port.
	if (dport == 53) {
		__u32 key0 = 0;
		struct netcfg *cfg = bpf_map_lookup_elem(&net_cfg, &key0);
		if (cfg && cfg->dns_redirect_port != 0) {
			ctx->user_ip4 = bpf_htonl(0x7f000001); // 127.0.0.1
			ctx->user_port = bpf_htons(cfg->dns_redirect_port);
			return 1; // allow the (rewritten) connection
		}
	}

	// HTTPS redirect: send :443 to the MITM proxy on 127.0.0.1:<port>. The
	// proxy recovers the destination hostname from the TLS SNI, so we don't
	// need to preserve the original IP. cgroup-scoped → only this sandbox.
	if (dport == 443) {
		__u32 key0 = 0;
		struct netcfg *cfg = bpf_map_lookup_elem(&net_cfg, &key0);
		if (cfg && cfg->https_redirect_port != 0) {
			ctx->user_ip4 = bpf_htonl(0x7f000001);
			ctx->user_port = bpf_htons(cfg->https_redirect_port);
			return 1;
		}
	}
	return decide_v4(ctx->user_ip4, dport);
}

SEC("cgroup/connect6")
int connect6(struct bpf_sock_addr *ctx)
{
	__u16 dport = bpf_ntohs(ctx->user_port);

	// DNS over IPv6: redirect to the IPv4 loopback proxy by... we can't change
	// family here, so instead we just allow :53 to fall through to the proxy
	// only if the app also tries IPv4. Simplest correct behavior: deny v6 DNS
	// so the resolver falls back to IPv4 (which we redirect). If enforcement is
	// off, allow normally.
	if (dport == 53) {
		__u32 key0 = 0;
		struct netcfg *cfg = bpf_map_lookup_elem(&net_cfg, &key0);
		if (cfg && cfg->enabled && cfg->dns_redirect_port != 0) {
			return 0; // block v6 DNS -> glibc retries over IPv4 -> redirected
		}
	}

	// Same for HTTPS: block v6 :443 when redirecting so the client retries over
	// IPv4, which connect4 redirects to the proxy.
	if (dport == 443) {
		__u32 key0 = 0;
		struct netcfg *cfg = bpf_map_lookup_elem(&net_cfg, &key0);
		if (cfg && cfg->enabled && cfg->https_redirect_port != 0) {
			return 0;
		}
	}

	__u8 addr[16];
	__builtin_memcpy(addr + 0,  &ctx->user_ip6[0], 4);
	__builtin_memcpy(addr + 4,  &ctx->user_ip6[1], 4);
	__builtin_memcpy(addr + 8,  &ctx->user_ip6[2], 4);
	__builtin_memcpy(addr + 12, &ctx->user_ip6[3], 4);
	return decide_v6(addr, dport);
}
