package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// dnsProxy is a small DNS server the sandbox is pointed at (via a bind-mounted
// resolv.conf → nameserver 127.0.0.1). For each query it checks the name
// against the network policy's host rules:
//   - allowed  → forward to a real upstream, record the answer IPs into the
//     cgroup/connect allowlist (so the connection that follows is permitted),
//     cache by TTL, and return the answer.
//   - disallowed → return NXDOMAIN (blocked at name resolution).
//
// This closes the hostname→IP gap: we learn the exact IPs the sandbox will use
// from the same query it will connect to, avoiding CDN/rotation mismatch.
type dnsProxy struct {
	rules    []hostRule
	upstream string // e.g. "1.1.1.1:53"
	enf      *netEnforcer
	out      *jsonOut

	mu    sync.Mutex
	cache map[string]cacheEntry

	port   uint16 // ephemeral port actually bound (per-sandbox)
	pc     net.PacketConn
	srvUDP *dns.Server
	srvTCP *dns.Server
	lnTCP  net.Listener
}

type hostRule struct {
	pattern string // "api.anthropic.com" or "*.anthropic.com"
	ports   []int
}

type cacheEntry struct {
	msg     *dns.Msg
	expires time.Time
}

// newDNSProxy builds a proxy from the network policy. Returns nil if there are
// no host rules to serve (pure-CIDR or no policy → nothing for DNS to do).
func newDNSProxy(cfg *Config, enf *netEnforcer, out *jsonOut) *dnsProxy {
	var rules []hostRule
	for _, r := range cfg.Network.Allow {
		if r.Host == "" {
			continue
		}
		ports := r.Ports
		if len(ports) == 0 {
			ports = []int{443} // sensible default
		}
		rules = append(rules, hostRule{pattern: strings.ToLower(r.Host), ports: ports})
	}
	if len(rules) == 0 {
		return nil
	}
	return &dnsProxy{
		rules:    rules,
		upstream: firstUpstream(),
		enf:      enf,
		out:      out,
		cache:    map[string]cacheEntry{},
	}
}

// Port returns the ephemeral port the proxy is listening on (per-sandbox).
func (p *dnsProxy) Port() uint16 { return p.port }

// Start binds an ephemeral 127.0.0.1:<port> for UDP and TCP and serves in the
// background. The OS-assigned port is unique per sandbox, so multiple sandboxes
// run in parallel; the eBPF connect hook redirects each cgroup's :53 traffic to
// its own proxy port. Returns the chosen port via Port().
func (p *dnsProxy) Start() error {
	handler := dns.HandlerFunc(p.handle)

	// Bind UDP on an ephemeral port.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("dns udp listen: %w", err)
	}
	p.pc = pc
	udpAddr := pc.LocalAddr().(*net.UDPAddr)
	p.port = uint16(udpAddr.Port)

	// Bind TCP on the SAME port (DNS falls back to TCP for large answers).
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p.port))
	if err != nil {
		pc.Close()
		return fmt.Errorf("dns tcp listen: %w", err)
	}
	p.lnTCP = ln

	p.srvUDP = &dns.Server{PacketConn: pc, Handler: handler}
	p.srvTCP = &dns.Server{Listener: ln, Handler: handler}

	go p.srvUDP.ActivateAndServe()
	go p.srvTCP.ActivateAndServe()
	return nil
}

func (p *dnsProxy) Stop() {
	if p.srvUDP != nil {
		p.srvUDP.Shutdown()
	}
	if p.srvTCP != nil {
		p.srvTCP.Shutdown()
	}
}

func (p *dnsProxy) handle(w dns.ResponseWriter, req *dns.Msg) {
	if len(req.Question) == 0 {
		p.refuse(w, req)
		return
	}
	q := req.Question[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")

	rule, ok := p.match(name)
	if !ok {
		// Name not allowed by policy → NXDOMAIN (looks like "no such host").
		p.emit(name, nil, false)
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeNameError)
		w.WriteMsg(m)
		return
	}

	// Serve from cache if fresh.
	if cached := p.fromCache(q); cached != nil {
		cached.Id = req.Id
		p.applyAnswerIPs(cached, rule)
		w.WriteMsg(cached)
		return
	}

	// Forward upstream.
	resp, err := dns.Exchange(req, p.upstream)
	if err != nil || resp == nil {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		w.WriteMsg(m)
		return
	}

	ips := p.applyAnswerIPs(resp, rule)
	p.emit(name, ips, true)
	p.toCache(q, resp)
	w.WriteMsg(resp)
}

// applyAnswerIPs walks the A/AAAA records in a response, allowlists each IP
// with the rule's ports, and returns them for logging.
func (p *dnsProxy) applyAnswerIPs(resp *dns.Msg, rule hostRule) []string {
	var ips []string
	for _, rr := range resp.Answer {
		var ip net.IP
		switch v := rr.(type) {
		case *dns.A:
			ip = v.A
		case *dns.AAAA:
			ip = v.AAAA
		default:
			continue
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if p.enf != nil {
			if err := p.enf.AddIP(addr, rule.ports); err != nil {
				fmt.Fprintf(os.Stderr, "dns: allowlist %s: %v\n", addr, err)
			}
		}
		ips = append(ips, addr.String())
	}
	return ips
}

// match returns the rule for a name if any host pattern allows it. Supports a
// leading "*." wildcard matching one-or-more leading labels.
func (p *dnsProxy) match(name string) (hostRule, bool) {
	for _, r := range p.rules {
		if r.pattern == name {
			return r, true
		}
		if strings.HasPrefix(r.pattern, "*.") {
			suffix := r.pattern[1:] // ".anthropic.com"
			if strings.HasSuffix(name, suffix) && len(name) > len(suffix) {
				return r, true
			}
		}
	}
	return hostRule{}, false
}

func (p *dnsProxy) fromCache(q dns.Question) *dns.Msg {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.cache[q.Name+fmt.Sprint(q.Qtype)]
	if !ok || time.Now().After(e.expires) {
		return nil
	}
	return e.msg.Copy()
}

func (p *dnsProxy) toCache(q dns.Question, resp *dns.Msg) {
	ttl := minTTL(resp)
	if ttl <= 0 {
		return
	}
	p.mu.Lock()
	p.cache[q.Name+fmt.Sprint(q.Qtype)] = cacheEntry{
		msg:     resp.Copy(),
		expires: time.Now().Add(time.Duration(ttl) * time.Second),
	}
	p.mu.Unlock()
}

func (p *dnsProxy) emit(host string, ips []string, allowed bool) {
	if p.out == nil {
		return
	}
	p.out.emit(map[string]any{
		"type":    "dns",
		"host":    host,
		"ips":     ips,
		"allowed": allowed,
	})
}

func (p *dnsProxy) refuse(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetRcode(req, dns.RcodeRefused)
	w.WriteMsg(m)
}

func minTTL(m *dns.Msg) uint32 {
	var ttl uint32
	for _, rr := range m.Answer {
		t := rr.Header().Ttl
		if ttl == 0 || t < ttl {
			ttl = t
		}
	}
	return ttl
}

// firstUpstream reads the host's /etc/resolv.conf to find a real resolver to
// forward to. Falls back to a public resolver if none is found.
func firstUpstream() string {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err == nil {
		for _, s := range cfg.Servers {
			// Skip loopback so we don't forward to ourselves.
			if ip, err := netip.ParseAddr(s); err == nil && !ip.IsLoopback() {
				return net.JoinHostPort(s, "53")
			}
		}
	}
	return "1.1.1.1:53"
}
