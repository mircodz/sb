package main

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Config is the full sandbox policy schema (see DESIGN.md). Enforcement
// sections (Filesystem, Network, Syscalls) are parsed and validated now but
// only some are acted upon yet; the rest print a "not yet enforced" warning
// until their implementation lands. Monitoring is always active.
type Config struct {
	Name       string           `yaml:"name"`
	Filesystem FilesystemConfig `yaml:"filesystem"`
	Network    NetworkConfig    `yaml:"network"`
	Proxy      ProxyConfig      `yaml:"proxy"`
	Syscalls   SyscallConfig    `yaml:"syscalls"`
	Monitor    MonitorConfig    `yaml:"monitor"`
}

// ProxyConfig controls the MITM HTTPS proxy (L7 visibility + enforcement).
// When Enabled, sb redirects the sandbox's :443 traffic through sb-proxy, which
// terminates TLS and applies the L7 Rules. The proxy OWNS HTTPS policy; the
// network section still governs non-443 / raw-socket / other-port traffic.
type ProxyConfig struct {
	Enabled bool        `yaml:"enabled"`
	Default string      `yaml:"default"` // "deny" | "allow" — action when no rule matches
	Rules   []ProxyRule `yaml:"rules"`
}

// ProxyRule matches an intercepted L7 request. All set fields must match (AND).
// First matching rule in order wins; its Action applies.
type ProxyRule struct {
	Host    string   `yaml:"host"`    // glob, e.g. "api.anthropic.com" or "*.github.com"
	Path    string   `yaml:"path"`    // glob, e.g. "/v1/*"
	Methods []string `yaml:"methods"` // e.g. [GET, POST]; empty = any
	GRPC    *bool    `yaml:"grpc"`    // if set, match only gRPC (or only non-gRPC)
	Action  string   `yaml:"action"`  // "allow" | "deny"
}

type FilesystemConfig struct {
	Allow []MountRule `yaml:"allow"`
	Tmpfs []string    `yaml:"tmpfs"`
}

type MountRule struct {
	Path string `yaml:"path"`
	Mode string `yaml:"mode"` // "ro" | "rw"
}

type NetworkConfig struct {
	Default string      `yaml:"default"` // "deny" | "allow"
	Allow   []NetRule   `yaml:"allow"`
}

type NetRule struct {
	Host  string `yaml:"host"`  // hostname (needs DNS snooping) — optional
	CIDR  string `yaml:"cidr"`  // raw IP/CIDR — optional
	Ports []int  `yaml:"ports"`
}

type SyscallConfig struct {
	Default     string   `yaml:"default"` // "allow" | "deny"
	Deny        []string `yaml:"deny"`
	Allow       []string `yaml:"allow"`
	OnViolation string   `yaml:"on_violation"` // "errno" | "kill" | "log"
}

type MonitorConfig struct {
	Syscalls bool `yaml:"syscalls"`
	Network  bool `yaml:"network"`
	Flows    bool `yaml:"flows"`
}

// defaultConfig is used when no -config file is given: monitor everything,
// enforce nothing. Preserves the current "just observe" behavior.
func defaultConfig() *Config {
	return &Config{
		Name: "default",
		Network:  NetworkConfig{Default: "allow"},
		Syscalls: SyscallConfig{Default: "allow", OnViolation: "errno"},
		Monitor: MonitorConfig{
			Syscalls: true,
			Network:  true,
			Flows:    true,
		},
	}
}

// loadConfig reads and validates a YAML policy file.
func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	// Start from defaults so omitted fields keep sane values.
	cfg := defaultConfig()
	cfg.Name = ""
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) validate() error {
	// Filesystem
	for i, m := range c.Filesystem.Allow {
		if m.Path == "" {
			return fmt.Errorf("filesystem.allow[%d]: path is required", i)
		}
		if m.Mode != "" && m.Mode != "ro" && m.Mode != "rw" {
			return fmt.Errorf("filesystem.allow[%d]: mode must be ro or rw, got %q", i, m.Mode)
		}
	}
	// Network
	switch c.Network.Default {
	case "", "allow", "deny":
	default:
		return fmt.Errorf("network.default must be allow or deny, got %q", c.Network.Default)
	}
	for i, r := range c.Network.Allow {
		if r.Host == "" && r.CIDR == "" {
			return fmt.Errorf("network.allow[%d]: need host or cidr", i)
		}
	}
	// Syscalls
	switch c.Syscalls.Default {
	case "", "allow", "deny":
	default:
		return fmt.Errorf("syscalls.default must be allow or deny, got %q", c.Syscalls.Default)
	}
	switch c.Syscalls.OnViolation {
	case "", "errno", "kill", "log":
	default:
		return fmt.Errorf("syscalls.on_violation must be errno|kill|log, got %q", c.Syscalls.OnViolation)
	}
	// Proxy
	switch c.Proxy.Default {
	case "", "allow", "deny":
	default:
		return fmt.Errorf("proxy.default must be allow or deny, got %q", c.Proxy.Default)
	}
	for i, r := range c.Proxy.Rules {
		if r.Action != "allow" && r.Action != "deny" {
			return fmt.Errorf("proxy.rules[%d]: action must be allow or deny, got %q", i, r.Action)
		}
		if r.Host == "" && r.Path == "" && len(r.Methods) == 0 && r.GRPC == nil {
			return fmt.Errorf("proxy.rules[%d]: rule matches nothing (set host/path/methods/grpc)", i)
		}
	}
	return nil
}

// warnUnenforced prints a notice for policy sections that are configured but
// whose enforcement is not yet implemented, so users aren't misled into
// thinking a restriction is active.
func (c *Config) warnUnenforced() {
	// Network CIDR rules ARE enforced now (cgroup/connect). Only warn about
	// hostname rules, which need DNS snooping (task #8).
	for _, r := range c.Network.Allow {
		if r.Host != "" && r.CIDR == "" {
			fmt.Fprintf(os.Stderr, "warning: network host rules (%q) need DNS snooping — not yet enforced\n", r.Host)
			break
		}
	}
}
