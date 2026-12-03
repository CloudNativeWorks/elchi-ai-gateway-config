package aigwconfig

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// SensitiveAction is what a request carrying a sensitive-data type gets.
type SensitiveAction string

const (
	// SensitiveOff: the type is not looked for in requests.
	SensitiveOff SensitiveAction = "off"
	// SensitiveFlag: the request goes on; the finding is recorded.
	SensitiveFlag SensitiveAction = "flag"
	// SensitiveBlock: the request is refused (403 sensitive_data).
	SensitiveBlock SensitiveAction = "block"
)

// Scope of the request scan.
const (
	// SensitiveScopeUser scans what the caller sends: user messages and tool
	// results (the default).
	SensitiveScopeUser = "user"
	// SensitiveScopeAll also scans system, developer and assistant messages.
	SensitiveScopeAll = "all"
)

// Bounds of a policy.
const (
	MaxSensitiveScanBytes = 16 << 20
	MaxSensitiveCustom    = 32
	maxAllowEntries       = 1000
	maxAllowEntryLen      = 256
)

// SensitiveTypes are the built-in sensitive-data types (the gateway's
// engine implements them; a test there keeps both lists equal).
var SensitiveTypes = []string{
	"private_key", "aws_access_key", "openai_key", "anthropic_key", "google_api_key", "github_token",
	"slack_token", "stripe_key", "jwt", "generic_secret",
	"credit_card", "iban", "tr_national_id", "phone", "email",
}

// credentialTypes are what the request log's old "secrets" detector covered.
var credentialTypes = SensitiveTypes[:10]

// SensitiveLikelihoods are the likelihood names, lowest first.
var SensitiveLikelihoods = []string{"very_unlikely", "unlikely", "possible", "likely", "very_likely"}

// SensitivePolicy is what sensitive data to look for in requests and what
// to do about it, and what to mask in the request log. Set once for the
// project (spec.sensitive); a gateway's (gateway.sensitive) overrides it
// type by type.
type SensitivePolicy struct {
	// Types are the built-in types' rules by name; a type not named is off
	// and masked in the log.
	Types map[string]SensitiveRule `yaml:"types" json:"types,omitempty"`
	// Custom are the administrator's own types.
	Custom []CustomSensitive `yaml:"custom" json:"custom,omitempty"`
	// Allow are values and email domains never reported.
	Allow *SensitiveAllow `yaml:"allow" json:"allow,omitempty"`
	// Scope is user (default) or all.
	Scope string `yaml:"scope" json:"scope,omitempty"`
	// MaxScanBytes bounds what a request scan reads (default 2 MiB).
	MaxScanBytes int `yaml:"maxScanBytes" json:"maxScanBytes,omitempty"`
	// MCP says which directions of a gateway's MCP traffic the policy
	// covers: the tools' arguments (and what users send) and their results
	// (and what servers send). Both by default.
	MCP *SensitiveMCP `yaml:"mcp" json:"mcp,omitempty"`
}

// SensitiveMCP turns a direction of the MCP scan off (nil: on).
type SensitiveMCP struct {
	Arguments *bool `yaml:"arguments" json:"arguments,omitempty"`
	Results   *bool `yaml:"results" json:"results,omitempty"`
}

// ScansMCPArguments: the policy scans what MCP clients send (tool
// arguments, prompt arguments, completions, their answers to servers).
func (p SensitivePolicy) ScansMCPArguments() bool {
	return p.Active() && (p.MCP == nil || p.MCP.Arguments == nil || *p.MCP.Arguments)
}

// ScansMCPResults: the policy scans what MCP servers send (tool results,
// errors, their requests and log messages to clients).
func (p SensitivePolicy) ScansMCPResults() bool {
	return p.Active() && (p.MCP == nil || p.MCP.Results == nil || *p.MCP.Results)
}

// BlocksMCPResults: the result scan blocks some type — a result that cannot
// be scanned must then not pass (the scanner's failure mode).
func (p SensitivePolicy) BlocksMCPResults() bool {
	if !p.ScansMCPResults() {
		return false
	}
	for _, r := range p.Types {
		if r.Action == SensitiveBlock {
			return true
		}
	}
	return slices.ContainsFunc(p.Custom, func(c CustomSensitive) bool { return c.Action == SensitiveBlock })
}

// mcpProtocolOnly are the JSON-RPC methods that carry only the protocol's
// own data (capabilities, listings, pings): never scanned — a tool
// description must not drop a whole listing. Every other method, unknown
// ones included, is scanned.
var mcpProtocolOnly = map[string]bool{
	"initialize": true, "ping": true, "logging/setLevel": true,
	"notifications/initialized": true, "notifications/cancelled": true, "notifications/roots/list_changed": true,
	"notifications/tools/list_changed": true, "notifications/prompts/list_changed": true, "notifications/resources/list_changed": true,
	"tools/list": true, "prompts/list": true, "resources/list": true, "resources/templates/list": true, "roots/list": true,
}

// MCPScans: a message of this JSON-RPC method (a request, a notification,
// or the answer to one) is scanned.
func MCPScans(method string) bool { return !mcpProtocolOnly[method] }

// SensitiveRule is one type's policy.
type SensitiveRule struct {
	Action SensitiveAction `yaml:"action" json:"action,omitempty"`
	// MinLikelihood overrides the likelihood the action needs (flag:
	// possible, block: likely).
	MinLikelihood string `yaml:"minLikelihood" json:"minLikelihood,omitempty"`
	// MinCount is how many findings the action needs (default 1); a block
	// rule short of it flags.
	MinCount int `yaml:"minCount" json:"minCount,omitempty"`
	// LogMask masks the type in the request log's content (default true).
	LogMask *bool `yaml:"logMask" json:"logMask,omitempty"`
}

// CustomSensitive is an administrator's own type: an RE2 pattern and, when
// keywords are set, one of them near the match.
type CustomSensitive struct {
	Name          string   `yaml:"name" json:"name"`
	Pattern       string   `yaml:"pattern" json:"pattern"`
	Keywords      []string `yaml:"keywords" json:"keywords,omitempty"`
	SensitiveRule `yaml:",inline"`
}

// SensitiveAllow lists what is never reported.
type SensitiveAllow struct {
	Values       []string `yaml:"values" json:"values,omitempty"`
	EmailDomains []string `yaml:"emailDomains" json:"emailDomains,omitempty"`
}

// Active says whether requests need scanning: some type flags or blocks.
func (p SensitivePolicy) Active() bool {
	for _, r := range p.Types {
		if r.Action == SensitiveFlag || r.Action == SensitiveBlock {
			return true
		}
	}
	for _, c := range p.Custom {
		if c.Action == SensitiveFlag || c.Action == SensitiveBlock {
			return true
		}
	}
	return false
}

// Masks says whether the log masks a type (built-in or custom).
func (p SensitivePolicy) Masks(typ string) bool {
	if r, ok := p.Types[typ]; ok && r.LogMask != nil {
		return *r.LogMask
	}
	for _, c := range p.Custom {
		if c.Name == typ && c.LogMask != nil {
			return *c.LogMask
		}
	}
	return true
}

var customSensitiveName = regexp.MustCompile(`^[a-z][a-z0-9_]{1,39}$`)

func (p *SensitivePolicy) validate() error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(p.Types)) {
		if !slices.Contains(SensitiveTypes, name) {
			errs = append(errs, fmt.Errorf("types: %q is not one of %s", name, strings.Join(SensitiveTypes, ", ")))
		}
		errs = append(errs, p.Types[name].validate(name))
	}
	if len(p.Custom) > MaxSensitiveCustom {
		errs = append(errs, fmt.Errorf("custom: at most %d types", MaxSensitiveCustom))
	}
	seen := map[string]bool{}
	for _, c := range p.Custom {
		switch {
		case !customSensitiveName.MatchString(c.Name):
			errs = append(errs, fmt.Errorf("custom %q: a name of lower-case letters, digits and _ (2-40)", c.Name))
		case slices.Contains(SensitiveTypes, c.Name):
			errs = append(errs, fmt.Errorf("custom %q: a built-in type has that name", c.Name))
		case seen[c.Name]:
			errs = append(errs, fmt.Errorf("custom %q is declared more than once", c.Name))
		}
		seen[c.Name] = true
		if re, err := regexp.Compile(c.Pattern); err != nil {
			errs = append(errs, fmt.Errorf("custom %q: pattern: %w", c.Name, err))
		} else if c.Pattern == "" || re.MatchString("") {
			errs = append(errs, fmt.Errorf("custom %q: the pattern matches empty text", c.Name))
		}
		errs = append(errs, c.validate("custom "+c.Name))
	}
	if p.Allow != nil {
		if len(p.Allow.Values)+len(p.Allow.EmailDomains) > maxAllowEntries {
			errs = append(errs, fmt.Errorf("allow: at most %d entries", maxAllowEntries))
		}
		for _, v := range append(slices.Clone(p.Allow.Values), p.Allow.EmailDomains...) {
			if len(v) > maxAllowEntryLen {
				errs = append(errs, fmt.Errorf("allow: an entry is longer than %d characters", maxAllowEntryLen))
				break
			}
		}
	}
	switch p.Scope {
	case "", SensitiveScopeUser, SensitiveScopeAll:
	default:
		errs = append(errs, fmt.Errorf("scope %q must be user or all", p.Scope))
	}
	if p.MaxScanBytes < 0 || p.MaxScanBytes > MaxSensitiveScanBytes {
		errs = append(errs, fmt.Errorf("maxScanBytes %d must be within 0..%d", p.MaxScanBytes, MaxSensitiveScanBytes))
	}
	return errors.Join(errs...)
}

func (r SensitiveRule) validate(name string) error {
	var errs []error
	switch r.Action {
	case "", SensitiveOff, SensitiveFlag, SensitiveBlock:
	default:
		errs = append(errs, fmt.Errorf("%s: action %q must be off, flag or block", name, r.Action))
	}
	if r.MinLikelihood != "" && !slices.Contains(SensitiveLikelihoods, r.MinLikelihood) {
		errs = append(errs, fmt.Errorf("%s: minLikelihood %q must be one of %s", name, r.MinLikelihood, strings.Join(SensitiveLikelihoods, ", ")))
	}
	if r.MinCount < 0 || r.MinCount > 1000 {
		errs = append(errs, fmt.Errorf("%s: minCount %d must be within 0..1000", name, r.MinCount))
	}
	return errors.Join(errs...)
}

// EffectiveSensitive is a gateway's policy: the project's, overridden by
// the gateway's type by type and field by field (what a gateway's rule
// leaves unset is the project's: overriding only the log keeps the
// project's action), custom types by name, allow lists joined, scope and
// bound when set. The
// request log's old capture.redact list, when set, says which types the
// log masks for a type whose rule does not.
func (m *Merged) EffectiveSensitive(g *Gateway) SensitivePolicy {
	var p SensitivePolicy
	if m.Sensitive != nil {
		p = clonePolicy(*m.Sensitive)
	}
	if o := g.Sensitive; o != nil {
		if p.Types == nil && len(o.Types) > 0 {
			p.Types = map[string]SensitiveRule{}
		}
		for name, r := range o.Types {
			p.Types[name] = overrideRule(p.Types[name], r)
		}
		for _, c := range o.Custom {
			if i := slices.IndexFunc(p.Custom, func(x CustomSensitive) bool { return x.Name == c.Name }); i >= 0 {
				p.Custom[i] = c
			} else {
				p.Custom = append(p.Custom, c)
			}
		}
		if o.Allow != nil {
			if p.Allow == nil {
				p.Allow = &SensitiveAllow{}
			}
			p.Allow.Values = append(p.Allow.Values, o.Allow.Values...)
			p.Allow.EmailDomains = append(p.Allow.EmailDomains, o.Allow.EmailDomains...)
		}
		if o.Scope != "" {
			p.Scope = o.Scope
		}
		if o.MaxScanBytes != 0 {
			p.MaxScanBytes = o.MaxScanBytes
		}
		if o.MCP != nil {
			if p.MCP == nil {
				p.MCP = &SensitiveMCP{}
			}
			if o.MCP.Arguments != nil {
				p.MCP.Arguments = o.MCP.Arguments
			}
			if o.MCP.Results != nil {
				p.MCP.Results = o.MCP.Results
			}
		}
	}
	if g.Capture != nil && g.Capture.Redact != nil {
		legacyRedact(&p, g.Capture.Redact)
	}
	return p
}

// overrideRule: base with each field o sets.
func overrideRule(base, o SensitiveRule) SensitiveRule {
	if o.Action != "" {
		base.Action = o.Action
	}
	if o.MinLikelihood != "" {
		base.MinLikelihood = o.MinLikelihood
	}
	if o.MinCount != 0 {
		base.MinCount = o.MinCount
	}
	if o.LogMask != nil {
		base.LogMask = o.LogMask
	}
	return base
}

func clonePolicy(p SensitivePolicy) SensitivePolicy {
	out := p
	out.Types = maps.Clone(p.Types)
	out.Custom = slices.Clone(p.Custom)
	if p.Allow != nil {
		a := SensitiveAllow{Values: slices.Clone(p.Allow.Values), EmailDomains: slices.Clone(p.Allow.EmailDomains)}
		out.Allow = &a
	}
	if p.MCP != nil {
		m := *p.MCP
		out.MCP = &m
	}
	return out
}

// legacyRedact maps capture.redact onto log masking: a builtin list masks
// only the types it names (for a type whose rule says nothing), its
// patterns become custom types that only mask.
func legacyRedact(p *SensitivePolicy, r *RedactSpec) {
	if r.Builtin != nil {
		named := map[string]bool{}
		for _, b := range r.Builtin {
			switch b {
			case "secrets":
				for _, t := range credentialTypes {
					named[t] = true
				}
			case "tckn":
				named["tr_national_id"] = true
			default:
				named[b] = true
			}
		}
		if p.Types == nil {
			p.Types = map[string]SensitiveRule{}
		}
		for _, t := range SensitiveTypes {
			rule := p.Types[t]
			if rule.LogMask == nil {
				v := named[t]
				rule.LogMask = &v
				p.Types[t] = rule
			}
		}
	}
	for i, pat := range r.Patterns {
		masked := true
		p.Custom = append(p.Custom, CustomSensitive{Name: fmt.Sprintf("log_pattern_%d", i+1), Pattern: pat,
			SensitiveRule: SensitiveRule{Action: SensitiveOff, LogMask: &masked}})
	}
}

// sensitiveWarnings: accepted settings that will not do what they seem to.
func (m *Merged) sensitiveWarnings() []string {
	var out []string
	check := func(where string, p *SensitivePolicy) {
		if p == nil {
			return
		}
		if p.Types["generic_secret"].Action == SensitiveBlock {
			out = append(out, where+": generic_secret only flags — a high-entropy value cannot be told from an id, so it never blocks")
		}
		for _, name := range slices.Sorted(maps.Keys(p.Types)) {
			r := p.Types[name]
			if r.Action == SensitiveBlock && (r.MinLikelihood == "very_unlikely" || r.MinLikelihood == "unlikely") {
				out = append(out, fmt.Sprintf("%s: %s blocks from %s — ordinary numbers and ids will be refused", where, name, r.MinLikelihood))
			}
		}
	}
	check("spec.sensitive", m.Sensitive)
	for i := range m.Gateways {
		check("gateway "+m.Gateways[i].Name+" sensitive", m.Gateways[i].Sensitive)
	}
	return out
}
