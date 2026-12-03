package aigwconfig

import (
	"encoding/json"
	"testing"
)

// 2026-12-03: a gateway's policy covers its MCP traffic too — the tools'
// arguments and their results — unless turned off per direction.
func TestSensitiveMCPDirections(t *testing.T) {
	off, on := false, true
	block := SensitivePolicy{Types: map[string]SensitiveRule{"credit_card": {Action: SensitiveBlock}}}
	flag := SensitivePolicy{Types: map[string]SensitiveRule{"email": {Action: SensitiveFlag}}}
	if !block.ScansMCPArguments() || !block.ScansMCPResults() {
		t.Fatal("both directions by default")
	}
	if (SensitivePolicy{}).ScansMCPArguments() || (SensitivePolicy{}).ScansMCPResults() {
		t.Fatal("an inactive policy scans nothing")
	}
	p := block
	p.MCP = &SensitiveMCP{Results: &off}
	if !p.ScansMCPArguments() || p.ScansMCPResults() {
		t.Fatal("results off")
	}
	if !block.BlocksMCPResults() || flag.BlocksMCPResults() || p.BlocksMCPResults() {
		t.Fatal("BlocksMCPResults: a block rule, results on")
	}
	custom := SensitivePolicy{Custom: []CustomSensitive{{Name: "ticket", Pattern: "INC-[0-9]+", SensitiveRule: SensitiveRule{Action: SensitiveBlock}}}}
	if !custom.BlocksMCPResults() {
		t.Fatal("a custom block rule blocks")
	}

	// a gateway overrides direction by direction
	m := &Merged{Sensitive: &SensitivePolicy{Types: block.Types, MCP: &SensitiveMCP{Arguments: &off}}}
	g := &Gateway{Name: "g", Sensitive: &SensitivePolicy{MCP: &SensitiveMCP{Results: &off}}}
	e := m.EffectiveSensitive(g)
	if e.ScansMCPArguments() || e.ScansMCPResults() {
		t.Fatalf("project arguments off + gateway results off: %+v", e.MCP)
	}
	g.Sensitive.MCP.Arguments = &on
	if e := m.EffectiveSensitive(g); !e.ScansMCPArguments() || e.ScansMCPResults() {
		t.Fatalf("gateway turns arguments back on: %+v", e.MCP)
	}
	// the project's policy is not changed by a gateway's override
	if m.Sensitive.MCP.Results != nil || *m.Sensitive.MCP.Arguments {
		t.Fatalf("project policy mutated: %+v", m.Sensitive.MCP)
	}
	// unset stays out of the JSON (a set without it keeps its version)
	b, _ := json.Marshal(block)
	if string(b) != `{"types":{"credit_card":{"action":"block"}}}` {
		t.Fatalf("json %s", b)
	}
}

// Which JSON-RPC messages carry what users and servers send (the rest is
// the protocol's own): unknown methods are scanned.
func TestMCPScannableMessages(t *testing.T) {
	for m, want := range map[string]bool{
		"tools/call": true, "prompts/get": true, "completion/complete": true, "resources/read": true, "resources/subscribe": true,
		"sampling/createMessage": true, "elicitation/create": true, "notifications/message": true, "notifications/progress": true,
		"some/new_method": true, "": true,
		"initialize": false, "ping": false, "notifications/initialized": false, "notifications/cancelled": false,
		"notifications/roots/list_changed": false, "tools/list": false, "prompts/list": false, "resources/list": false,
		"resources/templates/list": false, "logging/setLevel": false,
	} {
		if got := MCPScans(m); got != want {
			t.Errorf("MCPScans(%q) = %v, want %v", m, got, want)
		}
	}
}
