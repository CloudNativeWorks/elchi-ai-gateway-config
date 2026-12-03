package aigwconfig

import (
	"strings"
	"testing"
)

// 2026-12-03: a user's own token reached the server only as Authorization —
// a server taking its key in another header (X-API-Key) had no way to take a
// user's own. personalTokenHeader names it.
func TestMCPPersonalTokenHeader(t *testing.T) {
	m, err := LoadFiles(mcpFiles(t, "      personalToken: required\n", "      personalToken: required\n      personalTokenHeader: X-API-Key\n"))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := m.MCPServer("jira")
	if s.EffectivePersonalTokenHeader() != "x-api-key" {
		t.Fatalf("header %q", s.EffectivePersonalTokenHeader())
	}
	g, _ := m.MCPServer("github")
	if g.EffectivePersonalTokenHeader() != "authorization" {
		t.Fatalf("default %q", g.EffectivePersonalTokenHeader())
	}
	for name, header := range map[string]string{
		"no personal tokens": "",
		"not a header":       "X API Key",
		"the session's":      "Mcp-Session-Id",
		"the gateway's":      "x-elchi-consumer",
		"the proxy's":        "X-Ai-Eg-Mcp-Backend",
		"a hop":              "Connection",
		"the host":           "Host",
		"pseudo":             ":authority",
	} {
		repl := "      personalToken: required\n      personalTokenHeader: \"" + header + "\"\n"
		if name == "no personal tokens" {
			repl = "      personalTokenHeader: X-API-Key\n"
		}
		if _, err := LoadFiles(mcpFiles(t, "      personalToken: required\n", repl)); err == nil || !strings.Contains(err.Error(), "personalTokenHeader") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// One x-elchi-mcp-token went to every server taking users' own tokens: a user
// with a jira token and a kubernetes key could not send both. A server's own
// header, x-elchi-mcp-token-<server>, carries its token and wins.
func TestMCPServerTokenHeader(t *testing.T) {
	if got := MCPServerTokenHeader("kube"); got != "x-elchi-mcp-token-kube" {
		t.Fatalf("%q", got)
	}
}
