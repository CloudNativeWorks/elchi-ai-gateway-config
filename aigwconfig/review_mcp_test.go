package aigwconfig

import (
	"fmt"
	"strings"
	"testing"
)

// Review 2026-12-03 (robustness of the MCP schema).

// A tool name written with its server's prefix matches nothing upstream (the
// selector sees the bare name): an exclusion of github__delete_repo excluded
// nothing (fails open), a grant of it allowed nothing.
func TestMCPToolNamesAreBare(t *testing.T) {
	for name, r := range map[string][2]string{
		"selector exclude": {"tools: { exclude: [delete_repo] }", "tools: { exclude: [github__delete_repo] }"},
		"selector include": {"tools: { exclude: [delete_repo] }", "tools: { include: [github__echo] }"},
		"grant":            {"{ server: github, tools: [echo] }", "{ server: github, tools: [github__echo] }"},
	} {
		_, err := LoadFiles(mcpFiles(t, r[0], r[1]))
		if err == nil || !strings.Contains(err.Error(), "without the") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// another server's prefix is a tool name like any other
	if _, err := LoadFiles(mcpFiles(t, "tools: { exclude: [delete_repo] }", "tools: { exclude: [jira__x] }")); err != nil {
		t.Errorf("another server's prefix: %v", err)
	}
}

// The seed is a secret: 32 bytes of anything (16 "é", 32 spaces) were taken.
func TestMCPSessionSeedIsPrintable(t *testing.T) {
	for _, seed := range []string{strings.Repeat("é", 16), `"` + strings.Repeat(" ", 32) + `"`, `"0123456789abcdef 0123456789abcdef"`} {
		if _, err := LoadFiles(mcpFiles(t, "0123456789abcdef0123456789abcdef", seed)); err == nil {
			t.Errorf("seed %q accepted", seed)
		}
	}
}

// The server warning counted only consumers with a key (the grant warning was
// fixed in v0.7.1): team-d, enabled and granted jira, has no key yet.
func TestMCPServerWarningIgnoresMissingKeys(t *testing.T) {
	m, err := LoadFiles(mcpFiles(t, "      keys: [KEY_D]\n", "      keys: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(m.Warnings(), "\n"); strings.Contains(w, `MCP server "jira" of gateway "agents"`) {
		t.Fatalf("a keyless consumer's server warned: %s", w)
	}
}

// Selectors that hide more than they seem to.
func TestMCPSelectorWarnings(t *testing.T) {
	m, err := LoadFiles(mcpFiles(t, "tools: { exclude: [delete_repo] }", "tools: { excludeRegex: ['x?'] }"))
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(m.Warnings(), "\n"); !strings.Contains(w, `MCP server "github"`) || !strings.Contains(w, "every tool") {
		t.Errorf("an exclusion matching every name: %s", w)
	}
	m, err = LoadFiles(mcpFiles(t, "tools: { exclude: [delete_repo] }", "tools: { includeRegex: ['read'] }"))
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(m.Warnings(), "\n"); !strings.Contains(w, "anchor") {
		t.Errorf("an unanchored include: %s", w)
	}
}

// Thousands of consumers × tools made thousands of warnings, logged on every
// reload and every courier validate.
func TestMCPWarningsScale(t *testing.T) {
	m := &Merged{MCPServers: []MCPServer{{Name: "github", Tools: &MCPToolSelector{Exclude: []string{"t0", "t1", "t2"}}}}}
	m.Gateways = []Gateway{{Name: "agents", RequireKey: true, MCP: &GatewayMCP{Servers: []string{"github"}}}, {Name: "other", RequireKey: true}}
	for c := range 2000 {
		m.Consumers = append(m.Consumers, Consumer{Name: fmt.Sprintf("c-%d", c), Gateways: []string{"other"},
			MCP: []ConsumerMCP{{Server: "github", Tools: []string{"t0", "t1", "t2"}}}})
	}
	if w := m.Warnings(); len(w) > 20 {
		t.Fatalf("%d warnings for one server, three tools", len(w))
	}
	// one consumer still gets a line of its own (the UI shows it on its page)
	m.Consumers = m.Consumers[:1]
	if w := strings.Join(m.Warnings(), "\n"); !strings.Contains(w, `consumer "c-0"`) {
		t.Fatalf("a single consumer's warning: %s", w)
	}
}
