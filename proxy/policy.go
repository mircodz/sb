package proxy

import "net/http"

// Decision is what a Policy returns for a request.
type Decision int

const (
	Allow Decision = iota // forward upstream
	Block                 // reject with a synthetic response
)

// Request is the L7 view handed to a Policy. It is protocol-agnostic: the same
// shape describes an HTTP/1.1, HTTP/2, or gRPC call (gRPC is h2 with a
// application/grpc content-type and a /Service/Method path).
type Request struct {
	Host     string // authority (SNI/:authority/Host)
	Method   string // GET, POST, ... (gRPC uses POST)
	Path     string // /v1/messages, /pkg.Svc/Method for gRPC
	Proto    string // "HTTP/1.1", "HTTP/2.0"
	IsGRPC   bool   // application/grpc content-type
	Header   http.Header
}

// Policy decides what to do with each intercepted request and observes traffic.
// Implementations must be safe for concurrent use.
type Policy interface {
	// OnRequest is called before forwarding. Returning Block stops the request
	// and BlockResponse is used to answer the client.
	OnRequest(r *Request) Decision
}

// LogPolicy is the default: it observes (via the proxy's log func) and allows
// everything. Enforcement policies embed or replace it.
type LogPolicy struct{}

func (LogPolicy) OnRequest(*Request) Decision { return Allow }

// classify fills protocol-level flags from an *http.Request.
func classify(r *http.Request) *Request {
	req := &Request{
		Host:   r.Host,
		Method: r.Method,
		Path:   r.URL.Path,
		Proto:  r.Proto,
		Header: r.Header,
	}
	if ct := r.Header.Get("Content-Type"); ct == "application/grpc" ||
		len(ct) > 16 && ct[:16] == "application/grpc" {
		req.IsGRPC = true
	}
	return req
}
