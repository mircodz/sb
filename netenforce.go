package main

import (
	"fmt"
	"net/netip"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// netEnforcer loads and attaches the cgroup/connect programs and populates the
// CIDR allowlist from the network policy. It runs in the parent (privileged)
// context; the sandboxed child is unaffected by its privilege.
type netEnforcer struct {
	objs  netenforceObjects
	links []link.Link
	cfg   netenforceNetcfg // current config, mutated incrementally
}

// writeCfg persists the current cfg into the eBPF map (single entry).
func (ne *netEnforcer) writeCfg() error {
	return ne.objs.NetCfg.Update(uint32(0), &ne.cfg, ebpf.UpdateAny)
}

// setupNetEnforce loads the programs, programs the allowlist + config from the
// network policy, and attaches to the given cgroup. Returns nil enforcer (and
// no error) if the policy requests no enforcement, so callers can skip cleanly.
func setupNetEnforce(cfg *Config, cgroupPath string) (*netEnforcer, error) {
	// Only enforce when the policy is deny-by-default OR has explicit rules.
	enforce := cfg.Network.Default == "deny" || len(cfg.Network.Allow) > 0
	if !enforce {
		return nil, nil
	}

	ne := &netEnforcer{}
	if err := loadNetenforceObjects(&ne.objs, nil); err != nil {
		return nil, fmt.Errorf("load netenforce: %w", err)
	}

	// Program config: enabled, and default action.
	defaultAllow := uint8(0)
	if cfg.Network.Default == "allow" {
		defaultAllow = 1
	}
	ne.cfg = netenforceNetcfg{Enabled: 1, DefaultAllow: defaultAllow}
	if err := ne.writeCfg(); err != nil {
		ne.objs.Close()
		return nil, fmt.Errorf("set net cfg: %w", err)
	}

	// Populate the allowlist from CIDR rules. Hostname rules are deferred to
	// DNS snooping (task #8) — warn and skip for now.
	for _, r := range cfg.Network.Allow {
		if r.Host != "" && r.CIDR == "" {
			fmt.Fprintf(os.Stderr,
				"warning: network rule host=%q not yet enforced (needs DNS snooping); use cidr for now\n",
				r.Host)
			continue
		}
		if r.CIDR == "" {
			continue
		}
		if err := ne.addCIDR(r.CIDR, r.Ports); err != nil {
			ne.objs.Close()
			return nil, fmt.Errorf("add cidr %s: %w", r.CIDR, err)
		}
	}

	// Attach both connect hooks to the cgroup.
	for _, a := range []struct {
		name string
		prog *ebpf.Program
		typ  ebpf.AttachType
	}{
		{"connect4", ne.objs.Connect4, ebpf.AttachCGroupInet4Connect},
		{"connect6", ne.objs.Connect6, ebpf.AttachCGroupInet6Connect},
	} {
		l, err := link.AttachCgroup(link.CgroupOptions{
			Path:    cgroupPath,
			Attach:  a.typ,
			Program: a.prog,
		})
		if err != nil {
			ne.Close()
			return nil, fmt.Errorf("attach %s: %w", a.name, err)
		}
		ne.links = append(ne.links, l)
	}
	return ne, nil
}

// SetDNSRedirectPort programs the eBPF config so :53 traffic from the sandbox
// cgroup is redirected to 127.0.0.1:<port>. Updates only that field.
func (ne *netEnforcer) SetDNSRedirectPort(port uint16) error {
	ne.cfg.DnsRedirectPort = port
	return ne.writeCfg()
}

// SetHTTPSRedirectPort programs the eBPF config so :443 traffic from the
// sandbox cgroup is redirected to the MITM proxy on 127.0.0.1:<port>. Updates
// only that field so it does not clobber the DNS redirect port.
func (ne *netEnforcer) SetHTTPSRedirectPort(port uint16) error {
	ne.cfg.HttpsRedirectPort = port
	return ne.writeCfg()
}

// AddIP allowlists a single resolved address (a /32 or /128) with the given
// ports. Called by the DNS proxy as it learns host→IP mappings, so the
// cgroup/connect layer permits exactly the IPs the sandbox was told to use.
func (ne *netEnforcer) AddIP(ip netip.Addr, ports []int) error {
	var ps netenforcePortset
	for i, p := range ports {
		if i >= len(ps.Ports) {
			break
		}
		ps.Ports[i] = uint16(p)
	}
	if ip.Is4() {
		k := netenforceLpmV4Key{Prefixlen: 32, Addr: ip.As4()}
		return ne.objs.AllowV4.Update(&k, &ps, ebpf.UpdateAny)
	}
	k := netenforceLpmV6Key{Prefixlen: 128, Addr: ip.As16()}
	return ne.objs.AllowV6.Update(&k, &ps, ebpf.UpdateAny)
}

// addCIDR inserts one CIDR rule with its allowed ports into the right trie.
func (ne *netEnforcer) addCIDR(cidr string, ports []int) error {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return err
	}
	var ps netenforcePortset
	for i, p := range ports {
		if i >= len(ps.Ports) {
			break
		}
		ps.Ports[i] = uint16(p)
	}
	addr := prefix.Addr()
	bits := uint32(prefix.Bits())

	if addr.Is4() {
		k := netenforceLpmV4Key{Prefixlen: bits, Addr: addr.As4()}
		return ne.objs.AllowV4.Update(&k, &ps, ebpf.UpdateAny)
	}
	k := netenforceLpmV6Key{Prefixlen: bits, Addr: addr.As16()}
	return ne.objs.AllowV6.Update(&k, &ps, ebpf.UpdateAny)
}

func (ne *netEnforcer) Close() {
	for _, l := range ne.links {
		l.Close()
	}
	ne.objs.Close()
}
