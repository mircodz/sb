package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/mirco/sb/proxy"
)

// mitmProxy is a spawned, unprivileged sb-proxy process running in transparent
// mode. sb (the privileged parent) redirects the sandbox cgroup's :443 traffic
// to it via eBPF; its CA is injected into the sandbox so the app trusts the
// intercepted certs.
//
// Privilege note: the proxy runs UNPRIVILEGED (a separate process). All the
// caps (eBPF redirect) stay in sb. The proxy is a big TLS-parsing surface, so
// keeping it out of the cap-holding process is deliberate.
type mitmProxy struct {
	cmd       *exec.Cmd
	port      uint16
	caPath    string
	rulesPath string
}

// startMITMProxy launches sb-proxy in transparent mode on an ephemeral loopback
// port and waits for it to report readiness + write its CA. tag names the temp
// files (per-sandbox). The proxy's L7 rules are serialized from cfg.Proxy.
func startMITMProxy(tag uint64, cfg *Config) (*mitmProxy, error) {
	// Pick a free ephemeral port ourselves so we know it before the proxy
	// starts (the eBPF redirect needs it). Bind+close to reserve, then hand it
	// to the proxy — a tiny race window, acceptable for loopback.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("reserve proxy port: %w", err)
	}
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	l.Close()

	caPath := filepath.Join(os.TempDir(), fmt.Sprintf(".sb-proxy-ca-%d.pem", tag))

	// Serialize L7 rules for the proxy to enforce.
	rulesPath := filepath.Join(os.TempDir(), fmt.Sprintf(".sb-proxy-rules-%d.json", tag))
	if err := writeProxyRules(rulesPath, cfg); err != nil {
		return nil, fmt.Errorf("write proxy rules: %w", err)
	}

	// Locate sb-proxy: next to our own binary, else on PATH.
	bin := "sb-proxy"
	if self, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(self), "sb-proxy")
		if _, err := os.Stat(cand); err == nil {
			bin = cand
		}
	}

	cmd := exec.Command(bin,
		"-listen", fmt.Sprintf("127.0.0.1:%d", port),
		"-mode", "transparent",
		"-ca", caPath,
		"-rules", rulesPath,
	)
	// Proxy L7 events go to its own stdout; surface stderr for diagnostics.
	cmd.Stderr = os.Stderr
	cmd.Stdout = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("spawn sb-proxy: %w", err)
	}

	// Wait for the CA file to appear (proxy writes it on startup).
	if err := waitForFile(caPath, 3*time.Second); err != nil {
		cmd.Process.Kill()
		return nil, fmt.Errorf("sb-proxy did not start (no CA at %s): %w", caPath, err)
	}

	return &mitmProxy{cmd: cmd, port: port, caPath: caPath, rulesPath: rulesPath}, nil
}

// writeProxyRules serializes the config's proxy rules into the JSON format the
// proxy package's RulePolicy expects.
func writeProxyRules(path string, cfg *Config) error {
	rp := proxy.RulePolicy{Default: cfg.Proxy.Default}
	for _, r := range cfg.Proxy.Rules {
		rp.Rules = append(rp.Rules, proxy.Rule{
			Host:    r.Host,
			Path:    r.Path,
			Methods: r.Methods,
			GRPC:    r.GRPC,
			Action:  r.Action,
		})
	}
	data, err := json.Marshal(rp)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func (m *mitmProxy) stop() {
	if m.cmd != nil && m.cmd.Process != nil {
		m.cmd.Process.Kill()
		m.cmd.Wait()
	}
	os.Remove(m.caPath)
	os.Remove(m.rulesPath)
}

func waitForFile(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fi, err := os.Stat(path); err == nil && fi.Size() > 0 {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fmt.Errorf("timeout")
}

// caEnvForSandbox returns environment overrides that make common runtimes trust
// the proxy CA inside the sandbox. The CA is bound in at caInSandbox.
func caEnvForSandbox(caInSandbox string) []string {
	return []string{
		"SSL_CERT_FILE=" + caInSandbox,       // OpenSSL / curl / python-requests(certifi off)
		"NODE_EXTRA_CA_CERTS=" + caInSandbox, // Node.js / Claude Code
		"REQUESTS_CA_BUNDLE=" + caInSandbox,  // python requests
		"GIT_SSL_CAINFO=" + caInSandbox,      // git
		"CURL_CA_BUNDLE=" + caInSandbox,      // curl
	}
}
