// Package proxy is sb's MITM HTTPS proxy. It is structured in layers so each
// concern is swappable:
//
//	Interception  — how a connection arrives + how we learn the target host:
//	                explicit CONNECT (HTTPS_PROXY) or transparent (eBPF redirect
//	                + TLS SNI). See listen.go.
//	TLS terminate — MITM cert per SNI host, with ALPN advertising h2+http/1.1 so
//	                the stdlib negotiates the client protocol. See ca.go.
//	Protocol      — handled by net/http: http.Server dispatches HTTP/1.1 and
//	                HTTP/2 (hence gRPC, which is h2) automatically.
//	Forwarding    — net/http/httputil.ReverseProxy streams requests upstream,
//	                including h2/gRPC bidi streams and trailers.
//	Policy        — middleware around the handler observes and can allow/deny.
//
// HTTP/3 (QUIC/UDP) is intentionally out of scope for now: it needs a different
// interception path (UDP redirect + a QUIC stack). The interception layer is
// kept separate so h3 can be added without touching forwarding/policy.
package proxy

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httputil"
	"os"
)

// Proxy MITM-terminates TLS and forwards requests upstream via ReverseProxy.
type Proxy struct {
	ca     *CA
	policy Policy
	log    func(ev map[string]any)
}

// New returns a proxy. policy may be nil (defaults to observe-and-allow). log
// receives one map per request/event; nil logs to stderr.
func New(ca *CA, log func(map[string]any)) *Proxy {
	if log == nil {
		log = func(ev map[string]any) { fmt.Fprintf(os.Stderr, "proxy: %v\n", ev) }
	}
	return &Proxy{ca: ca, policy: LogPolicy{}, log: log}
}

// SetPolicy installs an enforcement/observation policy.
func (p *Proxy) SetPolicy(pol Policy) { p.policy = pol }

// handler is the core L7 handler: classify → policy → forward via ReverseProxy.
// It serves BOTH http/1.1 and http/2 (gRPC) because net/http hands us a
// normalized *http.Request either way.
func (p *Proxy) handler() http.Handler {
	rp := &httputil.ReverseProxy{
		// Director rewrites the outbound request to the real upstream. The
		// scheme is always https (we only intercept TLS); the host comes from
		// the request (SNI/:authority/Host).
		Director: func(req *http.Request) {
			req.URL.Scheme = "https"
			req.URL.Host = req.Host
		},
		// Upstream transport with h2 enabled so gRPC/h2 streams pass through.
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{}, // normal verification of the REAL server
		},
		FlushInterval: -1, // stream immediately (needed for gRPC/SSE)
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			p.log(map[string]any{"type": "proxy-error", "host": r.Host, "stage": "forward", "err": err.Error()})
			w.WriteHeader(http.StatusBadGateway)
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := classify(r)
		p.log(map[string]any{
			"type": "http", "host": req.Host, "method": req.Method,
			"path": req.Path, "proto": req.Proto, "grpc": req.IsGRPC,
		})
		if p.policy.OnRequest(req) == Block {
			p.log(map[string]any{"type": "http-block", "host": req.Host, "path": req.Path})
			http.Error(w, "blocked by sb policy", http.StatusForbidden)
			return
		}
		rp.ServeHTTP(w, r)
	})
}
