// Package proxy is a minimal MITM HTTPS proxy used to prove out TLS
// interception for sb. It generates a root CA in memory, signs per-host leaf
// certs on the fly, terminates TLS, logs L7 metadata, and passes traffic
// through to the real upstream.
//
// This first cut is deliberately a standard HTTP CONNECT forward proxy so it
// can be tested with `curl -x` WITHOUT the eBPF redirect — isolating the risky
// unknown (does TLS interception work / does the client accept our CA) from the
// kernel plumbing.
package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"sync"
	"time"
)

// CA holds an in-memory root certificate authority used to sign leaf certs for
// intercepted hosts.
type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte

	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

// NewCA generates a fresh ECDSA root CA valid for a year.
func NewCA() (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"sb-proxy"},
			CommonName:   "sb-proxy root CA",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{
		cert:    cert,
		key:     key,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		cache:   map[string]*tls.Certificate{},
	}, nil
}

// CertPEM returns the root CA certificate in PEM form, to be injected into the
// sandbox's trust store.
func (ca *CA) CertPEM() []byte { return ca.certPEM }

// WriteCertPEM writes the CA cert to a file (for injecting into the sandbox).
func (ca *CA) WriteCertPEM(path string) error {
	return os.WriteFile(path, ca.certPEM, 0o644)
}

// LeafFor returns (generating + caching) a leaf certificate for the given host,
// signed by the root CA.
func (ca *CA) LeafFor(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if c, ok := ca.cache[host]; ok {
		return c, nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	leaf := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  key,
	}
	ca.cache[host] = leaf
	return leaf, nil
}

// tlsConfigFor returns a *tls.Config that serves a freshly-minted leaf for
// whatever SNI host the client requests, advertising HTTP/2 + HTTP/1.1 via
// ALPN so the stdlib negotiates the client's protocol.
func (ca *CA) tlsConfigFor() *tls.Config {
	return &tls.Config{
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host := hello.ServerName
			if host == "" {
				return nil, fmt.Errorf("no SNI")
			}
			return ca.LeafFor(host)
		},
	}
}
