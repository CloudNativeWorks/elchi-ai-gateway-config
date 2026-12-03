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
	// MCPTokenHeader carries a user's own token for every server that takes
	// one (MCPServer.PersonalToken); the gateway sends it to the server, as
	// it was sent, in the server's PersonalTokenHeader (Authorization by
	// default). MCPServerTokenHeader carries one server's own and wins.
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
	// PersonalTokenHeader is the header a user's own token (sent in
	// x-elchi-mcp-token) reaches the server in, as it was sent: Authorization
	// by default, or the server's own (X-API-Key). Only with personalToken.
	PersonalTokenHeader string `yaml:"personalTokenHeader" json:"personalTokenHeader,omitempty"`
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

// MCPServerTokenHeader is the header carrying a user's own token for one
// server (x-elchi-mcp-token-<server>): it wins over MCPTokenHeader, so a user
// with tokens for several servers sends each its own.
func MCPServerTokenHeader(server string) string { return MCPTokenHeader + "-" + server }

// EffectivePersonalTokenHeader is PersonalTokenHeader with its default,
// lower-cased.
func (s *MCPServer) EffectivePersonalTokenHeader() string {
	if s.PersonalTokenHeader == "" {
		return "authorization"
	}
	return strings.ToLower(s.PersonalTokenHeader)
}

// mcpHeaderRe is an HTTP header name (RFC 9110 token).
var mcpHeaderRe = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]{1,64}$`)

// reservedHeader: headers a user's token may not be written to — the
// connection's and the message's own, the MCP session's, and the ones the
// gateway, the extproc and Envoy set and route by.
func reservedHeader(h string) bool {
	h = strings.ToLower(h)
	switch h {
	case "host", "connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade",
		"content-length", "content-type", "content-encoding", "accept", "accept-encoding", "expect",
		"mcp-session-id", "mcp-protocol-version", "last-event-id", "cookie", "forwarded":
		return true
	}
	for _, p := range []string{"x-elchi-", "x-ai-eg-", "x-envoy-", "x-forwarded-", "proxy-"} {
		if strings.HasPrefix(h, p) {
			return true
		}
	}
	return false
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
	if h := s.PersonalTokenHeader; h != "" {
		switch {
		case s.EffectivePersonalToken() == MCPTokenOff:
			errs = append(errs, errors.New("personalTokenHeader is set but the server takes no personal tokens (personalToken: optional or required)"))
		case !mcpHeaderRe.MatchString(h):
			errs = append(errs, fmt.Errorf("personalTokenHeader %q is not a header name", h))
		case reservedHeader(h):
			errs = append(errs, fmt.Errorf("personalTokenHeader %q is a header the connection, the MCP session or the gateway sets", h))
		}
	}
	if t := s.Tools; t != nil {
		if len(t.Include) > 0 && len(t.IncludeRegex) > 0 {
			errs = append(errs, errors.New("tools: include and includeRegex do not combine (the list wins, the expressions would be ignored): use one"))
		}
		for field, names := range map[string][]string{"include": t.Include, "exclude": t.Exclude} {
			for i, n := range names {
				if !mcpToolRe.MatchString(n) {
					errs = append(errs, fmt.Errorf("tools.%s[%d] %q is not a tool name (A-Z, a-z, 0-9, _ . / -, at most 128)", field, i, n))
				} else if err := bareTool(s.Name, n); err != nil {
					errs = append(errs, fmt.Errorf("tools.%s[%d]: %w", field, i, err))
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

// bareTool refuses a tool written with its server's prefix: selectors and
// grants name a server's tool as the server lists it ("delete_repo"), never as
// agents see it ("github__delete_repo") — that name matches nothing, so an
// exclusion of it would exclude nothing.
func bareTool(server, tool string) error {
	if server != "" && strings.HasPrefix(tool, server+MCPToolSeparator) {
		return fmt.Errorf("%q: name the tool without the %q prefix (%q), as the server lists it", tool, server+MCPToolSeparator, strings.TrimPrefix(tool, server+MCPToolSeparator))
	}
	return nil
}

// validSeed: a session seed is a secret of printable ASCII without spaces.
func validSeed(s string) bool {
	if len(s) < MinMCPSessionSeed {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r > '~' {
			return false
		}
	}
	return true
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
			} else if err := bareTool(g.Server, t); err != nil {
				errs = append(errs, fmt.Errorf("mcp[%d].tools[%d]: %w", i, j, err))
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
	case m.MCPSessionSeed != "" && !validSeed(m.MCPSessionSeed):
		errs = append(errs, fmt.Errorf("spec.mcp.sessionSeed must be at least %d printable ASCII characters, no spaces", MinMCPSessionSeed))
	}
	return errors.Join(errs...)
}

// mcpWarnings lists MCP settings that are accepted but likely wrong — one
// line per server, tool or consumer group, never per consumer × tool (two
// thousand consumers made eight thousand lines, logged on every reload); a
// single consumer keeps its own line (the UI shows it on its page).
func (m *Merged) mcpWarnings() []string {
	var out []string
	// a grant is about where the consumer may go, not whether it has a key
	// yet (a consumer is made first, its key issued after)
	reaches := func(c Consumer, g Gateway) bool {
		return g.RequireKey && (len(c.Gateways) == 0 || slices.Contains(c.Gateways, g.Name))
	}
	for _, s := range m.MCPServers {
		if s.Tools == nil {
			continue
		}
		for _, e := range s.Tools.ExcludeRegex {
			if re, err := regexp.Compile(e); err == nil && re.MatchString("") {
				out = append(out, fmt.Sprintf("MCP server %q: tools.excludeRegex %q matches every tool name, so the server serves none", s.Name, e))
			}
		}
		for _, e := range s.Tools.IncludeRegex {
			if !strings.HasPrefix(e, "^") || !strings.HasSuffix(e, "$") {
				out = append(out, fmt.Sprintf("MCP server %q: tools.includeRegex %q matches anywhere in a name (%q lets \"un%s_all\" through too): anchor it with ^ and $", s.Name, e, e, e))
			}
		}
	}
	for _, g := range m.Gateways {
		if g.MCP == nil {
			continue
		}
		for _, s := range g.MCP.Servers {
			if !slices.ContainsFunc(m.Consumers, func(c Consumer) bool {
				return !c.Disabled && reaches(c, g) && slices.ContainsFunc(c.MCP, func(x ConsumerMCP) bool { return x.Server == s })
			}) {
				out = append(out, fmt.Sprintf("MCP server %q of gateway %q: no enabled consumer is granted it, so none of its tools is listed", s, g.Name))
			}
		}
	}
	type group struct {
		key   string
		names []string
	}
	var order []string
	groups := map[string]*group{}
	add := func(key, consumer string) {
		g := groups[key]
		if g == nil {
			g = &group{key: key}
			groups[key] = g
			order = append(order, key)
		}
		g.names = append(g.names, consumer)
	}
	for _, c := range m.Consumers {
		for _, grant := range c.MCP {
			if !slices.ContainsFunc(m.Gateways, func(g Gateway) bool {
				return g.MCP != nil && slices.Contains(g.MCP.Servers, grant.Server) && reaches(c, g)
			}) {
				add("nogw\x00"+grant.Server, c.Name)
			}
			if s, ok := m.MCPServer(grant.Server); ok {
				for _, t := range grant.Tools {
					if !s.Tools.Allows(t) {
						add("hidden\x00"+grant.Server+"\x00"+t, c.Name)
					}
				}
			}
		}
		if q := c.Quota; q != nil && (q.MCPCallsPerMinute > 0 || q.MCPCallsPerDay > 0) && len(c.MCP) == 0 {
			add("quota", c.Name)
		}
	}
	for _, k := range order {
		names := groups[k].names
		parts := strings.Split(k, "\x00")
		who := fmt.Sprintf("consumer %q", names[0])
		if len(names) > 1 {
			shown := strings.Join(names[:min(3, len(names))], ", ")
			if len(names) > 3 {
				shown += fmt.Sprintf(" and %d more", len(names)-3)
			}
			who = fmt.Sprintf("%d consumers (%s)", len(names), shown)
		}
		one := len(names) == 1
		pick := func(single, many string) string {
			if one {
				return single
			}
			return many
		}
		switch parts[0] {
		case "nogw":
			out = append(out, fmt.Sprintf("%s may use MCP server %q, which no gateway %s may use serves: the grant allows nothing", who, parts[1], pick("it", "they")))
		case "hidden":
			out = append(out, fmt.Sprintf("%s %s tool %q of MCP server %q, which the server's tool selector hides: the entry allows nothing", who, pick("lists", "list"), parts[2], parts[1]))
		case "quota":
			out = append(out, fmt.Sprintf("%s %s an MCP call quota but may use no MCP server", who, pick("has", "have")))
		}
	}
	return out
}
