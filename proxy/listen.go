package proxy

import (
	"crypto/tls"
	"net"
	"net/http"

	"golang.org/x/net/http2"
)

// --- Interception layer -----------------------------------------------------
//
// Two ways a connection reaches us, both ending in a TLS-terminated conn passed
// to serveConn:
//   1. CONNECT   — explicit proxy (client set HTTPS_PROXY). We read the CONNECT
//                  line for the host, ACK, then MITM.
//   2. Transparent — eBPF redirected a :443 connection here. No CONNECT line;
//                  we learn the host from the TLS SNI.

// ServeConnect runs an explicit HTTP CONNECT forward proxy on ln. Testable with
// `curl -x`.
func (p *Proxy) ServeConnect(ln net.Listener) error {
	srv := &http.Server{Handler: http.HandlerFunc(p.handleConnect)}
	return srv.Serve(ln)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "only CONNECT", http.StatusMethodNotAllowed)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	raw, _, err := hj.Hijack()
	if err != nil {
		return
	}
	raw.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	p.mitm(raw)
}

// ServeTransparent accepts eBPF-redirected connections and MITMs them using SNI.
func (p *Proxy) ServeTransparent(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go p.mitm(c)
	}
}

// mitm terminates TLS on a raw client connection (learning the SNI host),
// negotiates ALPN, and dispatches to the h1/h2 handler.
func (p *Proxy) mitm(raw net.Conn) {
	defer raw.Close()
	tlsConn := tls.Server(raw, p.ca.tlsConfigFor())
	if err := tlsConn.Handshake(); err != nil {
		p.log(map[string]any{"type": "proxy-error", "stage": "handshake", "err": err.Error()})
		return
	}
	p.serveConn(tlsConn)
}

// serveConn dispatches a TLS-terminated connection to the right protocol server
// based on the ALPN result: "h2" → HTTP/2 server, else HTTP/1.1. Both use the
// same L7 handler (classify → policy → ReverseProxy), so gRPC/h2 and h1 share
// all policy/observation logic.
func (p *Proxy) serveConn(tlsConn *tls.Conn) {
	handler := p.handler()
	if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
		(&http2.Server{}).ServeConn(tlsConn, &http2.ServeConnOpts{Handler: handler})
		return
	}
	// HTTP/1.1: feed the single connection to a throwaway http.Server via a
	// one-shot listener, so the stdlib handles request parsing + response
	// writing (chunking, keep-alive, etc.) correctly.
	srv := &http.Server{Handler: handler}
	ln := newSingleConnListener(tlsConn)
	srv.Serve(ln) // returns when the conn closes
}

// singleConnListener yields one connection, then blocks until closed so
// http.Server serves exactly that connection and then stops.
type singleConnListener struct {
	conn net.Conn
	ch   chan net.Conn
}

func newSingleConnListener(c net.Conn) *singleConnListener {
	ch := make(chan net.Conn, 1)
	ch <- c
	return &singleConnListener{conn: c, ch: ch}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, net.ErrClosed
	}
	// Wrap so that when the served conn closes, the listener stops handing out.
	return &closeNotifyConn{Conn: c, onClose: func() {
		select {
		case <-l.ch:
		default:
		}
		close(l.ch)
	}}, nil
}
func (l *singleConnListener) Close() error   { return nil }
func (l *singleConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type closeNotifyConn struct {
	net.Conn
	onClose func()
	once    bool
}

func (c *closeNotifyConn) Close() error {
	if !c.once {
		c.once = true
		c.onClose()
	}
	return c.Conn.Close()
}
