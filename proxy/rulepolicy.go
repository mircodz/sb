package proxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// RulePolicy enforces an ordered list of L7 rules. First matching rule wins;
// if none match, Default applies. This is serializable so sb can hand it to the
// sb-proxy child process as JSON.
type RulePolicy struct {
	Default string `json:"default"` // "allow" | "deny"
	Rules   []Rule `json:"rules"`

	log func(map[string]any)
}

// Rule mirrors a config proxy rule. Empty match fields are wildcards.
type Rule struct {
	Host    string   `json:"host"`    // glob
	Path    string   `json:"path"`    // glob
	Methods []string `json:"methods"` // any-of; empty = any
	GRPC    *bool    `json:"grpc"`    // nil = don't care
	Action  string   `json:"action"`  // "allow" | "deny"
}

// NewRulePolicy builds a policy; log (optional) records match decisions.
func NewRulePolicy(def string, rules []Rule, log func(map[string]any)) *RulePolicy {
	if def == "" {
		def = "allow"
	}
	return &RulePolicy{Default: def, Rules: rules, log: log}
}

// OnRequest evaluates the rules top-down.
func (rp *RulePolicy) OnRequest(r *Request) Decision {
	for _, rule := range rp.Rules {
		if rule.matches(r) {
			if rp.log != nil {
				rp.log(map[string]any{
					"type": "policy-match", "host": r.Host, "path": r.Path,
					"action": rule.Action,
				})
			}
			if rule.Action == "deny" {
				return Block
			}
			return Allow
		}
	}
	if rp.Default == "deny" {
		return Block
	}
	return Allow
}

func (rule *Rule) matches(r *Request) bool {
	if rule.Host != "" && !globMatch(rule.Host, r.Host) {
		return false
	}
	if rule.Path != "" && !globMatch(rule.Path, r.Path) {
		return false
	}
	if len(rule.Methods) > 0 && !containsFold(rule.Methods, r.Method) {
		return false
	}
	if rule.GRPC != nil && *rule.GRPC != r.IsGRPC {
		return false
	}
	return true
}

// globMatch supports a leading/trailing "*" (via filepath.Match semantics) plus
// a "*." host-suffix wildcard. Case-insensitive for hosts.
func globMatch(pattern, s string) bool {
	pattern = strings.ToLower(pattern)
	s = strings.ToLower(s)
	if pattern == s {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		if strings.HasSuffix(s, suffix) && len(s) > len(suffix) {
			return true
		}
	}
	if ok, err := filepath.Match(pattern, s); err == nil && ok {
		return true
	}
	return false
}

func containsFold(list []string, v string) bool {
	for _, item := range list {
		if strings.EqualFold(item, v) {
			return true
		}
	}
	return false
}

// LoadRulePolicyFile reads a JSON-serialized RulePolicy from path (used by
// sb-proxy to receive rules from sb).
func LoadRulePolicyFile(path string, log func(map[string]any)) (*RulePolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rp RulePolicy
	if err := json.Unmarshal(data, &rp); err != nil {
		return nil, err
	}
	rp.log = log
	return &rp, nil
}
