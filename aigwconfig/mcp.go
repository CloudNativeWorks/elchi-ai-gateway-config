package aigwconfig

import (
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
)

// MCP (Model Context Protocol) servers reached through the gateways.
//
// The extproc's MCP proxy serves a gateway's MCP endpoint: it merges the
// tools of the gateway's servers (named "<server>__<tool>"), filters them per
// consumer and sends each call to its server through Envoy's loopback egress
// (127.0.0.1:MCPEgressPort). A server's address and shared credential are
// Envoy's (the egress route and the cluster's credential injector, generated
// by the control plane): they never reach the edge's conf.d.

// Contract constants shared by the gateway and the control plane.
const (
	// MCPEgressPort is the loopback port of every AI listener's MCP egress
	// entry ("<listener>-mcp", 127.0.0.1, reuse_port): the extproc's single
	// backend address. No other listener may use it.
	MCPEgressPort = 10088
	// MCPPath is the path a gateway's MCP endpoint is served on.
	MCPPath = "/mcp"
	// MCPTokenHeader carries a user's own token for a server that takes one
	// (MCPServer.PersonalToken); the gateway sends it to the server as
	// Authorization.
	MCPTokenHeader = "x-elchi-mcp-token"
	// MCPToolSeparator joins a server's name and its tool's ("github__echo").
	MCPToolSeparator = "__"
	// MinMCPSessionSeed is the shortest session seed accepted.
	MinMCPSessionSeed = 32
)

// The egress entry's access log contract: Envoy's header_to_metadata on the
// egress moves what the extproc sends about each call into this dynamic
// metadata namespace (and removes the headers before the server sees them);
// the gateway's MCP call log reads it from the access log.
const (
	MCPLogNamespace = "io.elchi.aigw.mcp"
	MCPLogConsumer  = "consumer" // from x-elchi-consumer
	MCPLogGateway   = "gateway"  // from x-ai-eg-mcp-route
	MCPLogServer    = "server"   // from x-ai-eg-mcp-backend
	MCPLogMethod    = "method"   // from x-ai-eg-mcp-metadata-method
	MCPLogTool      = "tool"     // from x-ai-eg-mcp-metadata-tool-name
)

// MCPSpec is the set-wide MCP setting (one file sets it).
type MCPSpec struct {
	// SessionSeed derives the key that encrypts MCP session ids. Every edge
	// of the project shares it, so a session survives a change of edge. The
	// control plane generates it.
	SessionSeed string `yaml:"sessionSeed" json:"sessionSeed"`
}

// LogValue redacts the seed.
func (s MCPSpec) LogValue() slog.Value {
	return slog.GroupValue(slog.Bool("sessionSeedSet", s.SessionSeed != ""))
}

// MCPTokenMode is whether a server takes a user's own token.
type MCPTokenMode string

const (
	// MCPTokenOff: the server's shared credential only (the default).
	MCPTokenOff MCPTokenMode = "off"
	// MCPTokenOptional: a user's token when sent, else the shared credential.
	MCPTokenOptional MCPTokenMode = "optional"
	// MCPTokenRequired: a user's token only; the server has no shared one.
	MCPTokenRequired MCPTokenMode = "required"
)

// MCPServer is one MCP server the gateways may serve.
type MCPServer struct {
	// Name prefixes the server's tools ("<name>__<tool>") and selects it at
	// the egress; a DNS label, so it never contains the separator.
	Name string `yaml:"name" json:"name"`
	// PersonalToken: off (default), optional or required.
	PersonalToken MCPTokenMode `yaml:"personalToken" json:"personalToken,omitempty"`
	// Tools narrows the tools the server exposes, to everyone.
	Tools *MCPToolSelector `yaml:"tools" json:"tools,omitempty"`
}

// EffectivePersonalToken is PersonalToken with its default.
func (s *MCPServer) EffectivePersonalToken() MCPTokenMode {
	if s.PersonalToken == "" {
		return MCPTokenOff
	}
	return s.PersonalToken
}

// MCPToolSelector is the upstream tool selector: an exclude wins; with an
// include list only the listed tools pass; regular expressions match
// anywhere in the name (anchor them with ^ and $). Include and IncludeRegex
// do not combine (upstream ignores the regexes when the list is set), so a
// set may hold only one of them.
type MCPToolSelector struct {
	Include      []string `yaml:"include" json:"include,omitempty"`
	IncludeRegex []string `yaml:"includeRegex" json:"includeRegex,omitempty"`
	Exclude      []string `yaml:"exclude" json:"exclude,omitempty"`
	ExcludeRegex []string `yaml:"excludeRegex" json:"excludeRegex,omitempty"`
}

// Allows reports whether the selector lets the tool through, the way the
// extproc decides (a nil selector allows everything). Invalid expressions
// match nothing; validation refuses them.
func (s *MCPToolSelector) Allows(tool string) bool {
	if s == nil {
		return true
	}
	if slices.Contains(s.Exclude, tool) || matchAny(s.ExcludeRegex, tool) {
		return false
	}
	switch {
	case len(s.Include) > 0:
		return slices.Contains(s.Include, tool)
	case len(s.IncludeRegex) > 0:
		return matchAny(s.IncludeRegex, tool)
	}
	return true
}

func matchAny(exprs []string, s string) bool {
	for _, e := range exprs {
		if re, err := regexp.Compile(e); err == nil && re.MatchString(s) {
			return true
		}
	}
	return false
}

// GatewayMCP serves MCP servers on a gateway (at MCPPath).
type GatewayMCP struct {
	Servers []string `yaml:"servers" json:"servers"`
}

// ConsumerMCP grants a consumer a server's tools: the listed ones, or every
// tool when the list is empty. A consumer with no grant may use no tool.
type ConsumerMCP struct {
	Server string   `yaml:"server" json:"server"`
	Tools  []string `yaml:"tools" json:"tools,omitempty"`
}

// mcpToolRe is an MCP tool name (the protocol's characters, 1-128).
var mcpToolRe = regexp.MustCompile(`^[A-Za-z0-9_./-]{1,128}$`)

// SplitMCPTool splits a gateway tool name ("github__echo") into the server's
// and the tool's.
func SplitMCPTool(name string) (server, tool string, ok bool) {
	server, tool, ok = strings.Cut(name, MCPToolSeparator)
	if !ok || server == "" || tool == "" {
		return "", "", false
	}
	return server, tool, true
}

// MCPServer returns the server of the set with that name.
func (m *Merged) MCPServer(name string) (*MCPServer, bool) {
	for i := range m.MCPServers {
		if m.MCPServers[i].Name == name {
			return &m.MCPServers[i], true
		}
	}
	return nil, false
}

// AllowsTool reports whether the consumer may call the server's tool on the
// gateway: the gateway serves the server, the consumer may use the gateway
// and was granted the tool, and the server's selector exposes it. Disabled
// consumers and keys are the key phase's (401); this is the tool's.
func (m *Merged) AllowsTool(c *Consumer, gateway, server, tool string) bool {
	if c == nil || (len(c.Gateways) > 0 && !slices.Contains(c.Gateways, gateway)) {
		return false
	}
	gi := slices.IndexFunc(m.Gateways, func(g Gateway) bool { return g.Name == gateway })
	if gi < 0 || m.Gateways[gi].MCP == nil || !slices.Contains(m.Gateways[gi].MCP.Servers, server) {
		return false
	}
	s, ok := m.MCPServer(server)
	if !ok || !s.Tools.Allows(tool) {
		return false
	}
	gi = slices.IndexFunc(c.MCP, func(g ConsumerMCP) bool { return g.Server == server })
	return gi >= 0 && (len(c.MCP[gi].Tools) == 0 || slices.Contains(c.MCP[gi].Tools, tool))
}

func (s *MCPServer) validate() error {
	var errs []error
	if s.Name == "" {
		errs = append(errs, errors.New("name is required"))
	} else if !nameRe.MatchString(s.Name) {
		errs = append(errs, fmt.Errorf("name %q must be a lowercase DNS-label (a-z, 0-9, '-')", s.Name))
	}
	switch s.PersonalToken {
	case "", MCPTokenOff, MCPTokenOptional, MCPTokenRequired:
	default:
		errs = append(errs, fmt.Errorf("personalToken %q must be off, optional or required", s.PersonalToken))
	}
	if t := s.Tools; t != nil {
		if len(t.Include) > 0 && len(t.IncludeRegex) > 0 {
			errs = append(errs, errors.New("tools: include and includeRegex do not combine (the list wins, the expressions would be ignored): use one"))
		}
		for field, names := range map[string][]string{"include": t.Include, "exclude": t.Exclude} {
			for i, n := range names {
				if !mcpToolRe.MatchString(n) {
					errs = append(errs, fmt.Errorf("tools.%s[%d] %q is not a tool name (A-Z, a-z, 0-9, _ . / -, at most 128)", field, i, n))
				}
			}
		}
		for field, exprs := range map[string][]string{"includeRegex": t.IncludeRegex, "excludeRegex": t.ExcludeRegex} {
			for i, e := range exprs {
				if _, err := regexp.Compile(e); err != nil {
					errs = append(errs, fmt.Errorf("tools.%s[%d]: %w", field, i, err))
				}
			}
		}
	}
	return errors.Join(errs...)
}

func (g *GatewayMCP) validate(requireKey bool) []error {
	var errs []error
	if len(g.Servers) == 0 {
		errs = append(errs, errors.New("mcp.servers: list at least one MCP server"))
	}
	for i, s := range g.Servers {
		if slices.Index(g.Servers, s) < i {
			errs = append(errs, fmt.Errorf("mcp.servers[%d]: %q is listed more than once", i, s))
		}
	}
	if !requireKey {
		errs = append(errs, errors.New("serves MCP, so it must require a key (requireKey): tools are granted per consumer"))
	}
	return errs
}

func validateConsumerMCP(grants []ConsumerMCP) []error {
	var errs []error
	for i, g := range grants {
		if g.Server == "" {
			errs = append(errs, fmt.Errorf("mcp[%d]: server is required", i))
		} else if slices.IndexFunc(grants, func(x ConsumerMCP) bool { return x.Server == g.Server }) < i {
			errs = append(errs, fmt.Errorf("mcp[%d]: server %q is listed more than once", i, g.Server))
		}
		for j, t := range g.Tools {
			if !mcpToolRe.MatchString(t) {
				errs = append(errs, fmt.Errorf("mcp[%d].tools[%d] %q is not a tool name (A-Z, a-z, 0-9, _ . / -, at most 128)", i, j, t))
			} else if slices.Index(g.Tools, t) < j {
				errs = append(errs, fmt.Errorf("mcp[%d].tools[%d]: %q is listed more than once", i, j, t))
			}
		}
	}
	return errs
}

// validateMCP checks the merged MCP settings against the set.
func (m *Merged) validateMCP() error {
	var errs []error
	servers := make(map[string]bool, len(m.MCPServers))
	for _, s := range m.MCPServers {
		if s.Name == "" {
			continue
		}
		if servers[s.Name] {
			errs = append(errs, fmt.Errorf("MCP server %q is declared more than once", s.Name))
		}
		servers[s.Name] = true
	}
	served := false
	for _, g := range m.Gateways {
		if g.MCP == nil {
			continue
		}
		served = true
		for _, s := range g.MCP.Servers {
			if !servers[s] {
				errs = append(errs, fmt.Errorf("gateway %q: unknown MCP server %q", g.Name, s))
			}
		}
	}
	for _, c := range m.Consumers {
		for _, g := range c.MCP {
			if g.Server != "" && !servers[g.Server] {
				errs = append(errs, fmt.Errorf("consumer %q: unknown MCP server %q", c.Name, g.Server))
			}
		}
	}
	if len(m.mcpFiles) > 1 {
		errs = append(errs, fmt.Errorf("spec.mcp is set in more than one file (%s): the project has one session seed", strings.Join(m.mcpFiles, ", ")))
	}
	switch {
	case served && m.MCPSessionSeed == "":
		errs = append(errs, errors.New("spec.mcp.sessionSeed is required when a gateway serves MCP: it encrypts the session ids"))
	case m.MCPSessionSeed != "" && len(m.MCPSessionSeed) < MinMCPSessionSeed:
		errs = append(errs, fmt.Errorf("spec.mcp.sessionSeed must be at least %d characters", MinMCPSessionSeed))
	}
	return errors.Join(errs...)
}

// mcpWarnings lists MCP settings that are accepted but likely wrong.
func (m *Merged) mcpWarnings() []string {
	var out []string
	usable := func(c Consumer, g Gateway) bool {
		return g.RequireKey && !c.Disabled && len(c.Keys) > 0 && (len(c.Gateways) == 0 || slices.Contains(c.Gateways, g.Name))
	}
	for _, g := range m.Gateways {
		if g.MCP == nil {
			continue
		}
		for _, s := range g.MCP.Servers {
			if !slices.ContainsFunc(m.Consumers, func(c Consumer) bool {
				return usable(c, g) && slices.ContainsFunc(c.MCP, func(x ConsumerMCP) bool { return x.Server == s })
			}) {
				out = append(out, fmt.Sprintf("MCP server %q of gateway %q: no enabled consumer may use it, so none of its tools is listed", s, g.Name))
			}
		}
	}
	// a grant is about where the consumer may go, not whether it has a key
	// yet (a consumer is made first, its key issued after)
	reaches := func(c Consumer, g Gateway) bool {
		return g.RequireKey && (len(c.Gateways) == 0 || slices.Contains(c.Gateways, g.Name))
	}
	for _, c := range m.Consumers {
		for _, grant := range c.MCP {
			if !slices.ContainsFunc(m.Gateways, func(g Gateway) bool {
				return g.MCP != nil && slices.Contains(g.MCP.Servers, grant.Server) && reaches(c, g)
			}) {
				out = append(out, fmt.Sprintf("consumer %q may use MCP server %q, which no gateway it may use serves: the grant allows nothing", c.Name, grant.Server))
			}
			if s, ok := m.MCPServer(grant.Server); ok {
				for _, t := range grant.Tools {
					if !s.Tools.Allows(t) {
						out = append(out, fmt.Sprintf("consumer %q lists tool %q of MCP server %q, which the server's tool selector hides: the entry allows nothing", c.Name, t, grant.Server))
					}
				}
			}
		}
		if q := c.Quota; q != nil && (q.MCPCallsPerMinute > 0 || q.MCPCallsPerDay > 0) && len(c.MCP) == 0 {
			out = append(out, fmt.Sprintf("consumer %q has an MCP call quota but may use no MCP server", c.Name))
		}
	}
	return out
}
