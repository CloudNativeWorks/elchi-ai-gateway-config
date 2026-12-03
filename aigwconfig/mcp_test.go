package aigwconfig

import (
	"strings"
	"testing"
)

// mcpDoc adds two MCP servers, the session seed and a keyed gateway serving
// them to the consumer fixtures; team-a may use github's echo only, team-b
// every tool of both.
const mcpDoc = `apiVersion: ai.elchi.io/v1
kind: AIGatewayConfig
spec:
  mcp:
    sessionSeed: 0123456789abcdef0123456789abcdef
  mcpServers:
    - name: github
      tools: { exclude: [delete_repo] }
    - name: jira
      personalToken: required
  gateways:
    - name: agents
      hosts: [agents.example.com]
      requireKey: true
      models: []
      mcp: { servers: [github, jira] }
  consumers:
    - name: team-c
      keys: [KEY_C]
      gateways: [agents]
      mcp:
        - { server: github, tools: [echo] }
      quota: { mcpCallsPerMinute: 60, mcpCallsPerDay: 1000 }
    - name: team-d
      keys: [KEY_D]
      mcp:
        - { server: github }
        - { server: jira }
`

func mcpFiles(t *testing.T, replace ...string) []File {
	t.Helper()
	doc := strings.NewReplacer(append([]string{"KEY_C", KeyHash("sk-elchi-c"), "KEY_D", KeyHash("sk-elchi-d")}, replace...)...).Replace(mcpDoc)
	return append(consumerFiles(""), File{Name: "mcp.yaml", Data: []byte(doc)})
}

func TestMCPLoad(t *testing.T) {
	m, err := LoadFiles(mcpFiles(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.MCPServers) != 2 || m.MCPSessionSeed != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("servers %+v seed %q", m.MCPServers, m.MCPSessionSeed)
	}
	if s, ok := m.MCPServer("jira"); !ok || s.EffectivePersonalToken() != MCPTokenRequired {
		t.Fatalf("jira: %+v", s)
	}
	if s, _ := m.MCPServer("github"); s.EffectivePersonalToken() != MCPTokenOff {
		t.Fatal("personalToken defaults to off")
	}
	c, _ := m.Consumer(KeyHash("sk-elchi-c"))
	if c.Quota.MCPCallsPerMinute != 60 || c.Quota.MCPCallsPerDay != 1000 {
		t.Fatalf("quota %+v", c.Quota)
	}
	if sum := m.Summaries(); len(sum) != 3 || strings.Join(sum[2].MCP, ",") != "github,jira" || sum[0].MCP != nil {
		t.Fatalf("summaries name the MCP servers a gateway serves: %+v", sum)
	}
	if w := strings.Join(m.Warnings(), "\n"); strings.Contains(w, "MCP") || strings.Contains(w, "mcp") {
		t.Fatalf("a correct MCP set warns nothing about MCP: %s", w)
	}
}

// Fields a set without MCP does not carry leave its version as it was
// before MCP existed (2026-12-03), so the upgrade reloads no edge.
func TestMCPLeavesOldVersions(t *testing.T) {
	m, err := LoadFiles(consumerFiles(""))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Hash(); got != "6a5cf7af63a05fea6b8279a26706aaf75b48204fc834d6c0ba872e0fc98e0c1e" {
		t.Fatalf("hash of a set without MCP changed: %s", got)
	}
	with, err := LoadFiles(mcpFiles(t))
	if err != nil {
		t.Fatal(err)
	}
	other, err := LoadFiles(mcpFiles(t, "personalToken: required", "personalToken: optional"))
	if err != nil {
		t.Fatal(err)
	}
	if with.ShortVersion() == m.ShortVersion() || with.ShortVersion() == other.ShortVersion() {
		t.Fatal("an MCP change moves the version")
	}
}

func TestMCPAllowsTool(t *testing.T) {
	m, err := LoadFiles(mcpFiles(t))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := m.Consumer(KeyHash("sk-elchi-c"))
	d, _ := m.Consumer(KeyHash("sk-elchi-d"))
	a, _ := m.Consumer(KeyHash("sk-elchi-a")) // no MCP grant
	cases := []struct {
		who                   *Consumer
		gateway, server, tool string
		want                  bool
	}{
		{c, "agents", "github", "echo", true},
		{c, "agents", "github", "sum", false},         // not listed
		{c, "agents", "jira", "echo", false},          // server not granted
		{c, "keyed", "github", "echo", false},         // gateway not in its list
		{d, "agents", "jira", "anything", true},       // no tools: every tool of the server
		{d, "agents", "github", "delete_repo", false}, // the server's selector hides it from everyone
		{a, "agents", "github", "echo", false},        // nothing granted by default
		{d, "keyed", "github", "echo", false},         // the gateway does not serve the server
	}
	for _, tc := range cases {
		if got := m.AllowsTool(tc.who, tc.gateway, tc.server, tc.tool); got != tc.want {
			t.Errorf("%s %s/%s/%s = %v, want %v", tc.who.Name, tc.gateway, tc.server, tc.tool, got, tc.want)
		}
	}
}

func TestMCPToolSelectorMatchesUpstream(t *testing.T) {
	cases := []struct {
		sel  MCPToolSelector
		tool string
		want bool
	}{
		{MCPToolSelector{}, "x", true},
		{MCPToolSelector{Include: []string{"a"}}, "a", true},
		{MCPToolSelector{Include: []string{"a"}}, "b", false},
		{MCPToolSelector{IncludeRegex: []string{"^get_"}}, "get_issue", true},
		{MCPToolSelector{IncludeRegex: []string{"^get_"}}, "set_issue", false},
		{MCPToolSelector{IncludeRegex: []string{"issue"}}, "get_issue_x", true}, // unanchored, like upstream
		{MCPToolSelector{Exclude: []string{"a"}}, "a", false},
		{MCPToolSelector{Include: []string{"a"}, Exclude: []string{"a"}}, "a", false}, // exclude wins
		{MCPToolSelector{ExcludeRegex: []string{"^delete"}}, "delete_repo", false},
		{MCPToolSelector{ExcludeRegex: []string{"^delete"}}, "list_repo", true},
	}
	for _, tc := range cases {
		if got := tc.sel.Allows(tc.tool); got != tc.want {
			t.Errorf("%+v allows %q = %v, want %v", tc.sel, tc.tool, got, tc.want)
		}
	}
}

func TestSplitMCPTool(t *testing.T) {
	for in, want := range map[string][2]string{
		"github__echo":     {"github", "echo"},
		"github__a__b":     {"github", "a__b"},
		"my-server__x.y/z": {"my-server", "x.y/z"},
	} {
		s, tool, ok := SplitMCPTool(in)
		if !ok || s != want[0] || tool != want[1] {
			t.Errorf("%q → %q %q %v", in, s, tool, ok)
		}
	}
	for _, in := range []string{"echo", "__echo", "github__", ""} {
		if _, _, ok := SplitMCPTool(in); ok {
			t.Errorf("%q split", in)
		}
	}
}

func TestMCPValidation(t *testing.T) {
	cases := []struct {
		name    string
		replace []string
		want    string
	}{
		{"server name", []string{"- name: github\n", "- name: Git_Hub\n"}, `name "Git_Hub" must be a lowercase DNS-label`},
		{"token mode", []string{"personalToken: required", "personalToken: sometimes"}, `personalToken "sometimes" must be off, optional or required`},
		{"bad regex", []string{"tools: { exclude: [delete_repo] }", "tools: { excludeRegex: ['(' ] }"}, "tools.excludeRegex[0]"},
		{"include and includeRegex", []string{"tools: { exclude: [delete_repo] }", "tools: { include: [a], includeRegex: [b] }"}, "include and includeRegex"},
		{"tool name", []string{"tools: { exclude: [delete_repo] }", "tools: { exclude: ['bad tool'] }"}, `tools.exclude[0] "bad tool"`},
		{"duplicate server", []string{"- name: jira\n", "- name: github\n"}, `MCP server "github" is declared more than once`},
		{"unknown gateway server", []string{"servers: [github, jira]", "servers: [github, gitlab]"}, `gateway "agents": unknown MCP server "gitlab"`},
		{"gateway server twice", []string{"servers: [github, jira]", "servers: [github, github]"}, `mcp.servers[1]: "github" is listed more than once`},
		{"gateway without servers", []string{"servers: [github, jira]", "servers: []"}, "mcp.servers: list at least one MCP server"},
		{"MCP needs a key", []string{"requireKey: true\n      models: []", "models: []"}, "serves MCP, so it must require a key"},
		{"unknown consumer server", []string{"{ server: jira }", "{ server: gitlab }"}, `consumer "team-d": unknown MCP server "gitlab"`},
		{"consumer server twice", []string{"{ server: jira }", "{ server: github }"}, `mcp[1]: server "github" is listed more than once`},
		{"consumer tool name", []string{"tools: [echo]", "tools: ['a b']"}, `mcp[0].tools[0] "a b"`},
		{"no seed", []string{"sessionSeed: 0123456789abcdef0123456789abcdef", "sessionSeed: \"\""}, "spec.mcp.sessionSeed is required"},
		{"short seed", []string{"sessionSeed: 0123456789abcdef0123456789abcdef", "sessionSeed: short"}, "at least 32 printable"},
		{"mcp quota bound", []string{"mcpCallsPerDay: 1000", "mcpCallsPerDay: 9007199254740992"}, "quota.mcpCallsPerDay must be at most"},
	}
	for _, tc := range cases {
		_, err := LoadFiles(mcpFiles(t, tc.replace...))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestMCPSeedInOneFile(t *testing.T) {
	files := append(mcpFiles(t), File{Name: "zz-seed.yaml", Data: []byte("apiVersion: ai.elchi.io/v1\nkind: AIGatewayConfig\nspec:\n  mcp: { sessionSeed: abcdefabcdefabcdefabcdefabcdefabcdef }\n")})
	if _, err := LoadFiles(files); err == nil || !strings.Contains(err.Error(), "spec.mcp is set in more than one file") {
		t.Fatalf("%v", err)
	}
}

func TestMCPWarnings(t *testing.T) {
	cases := []struct {
		name    string
		replace []string
		want    string
	}{
		{"server nobody may use", []string{"        - { server: jira }\n", ""}, `MCP server "jira" of gateway "agents": no enabled consumer is granted it`},
		{"consumer server on no gateway it may use", []string{"servers: [github, jira]", "servers: [github]"}, `consumer "team-d" may use MCP server "jira", which no gateway it may use serves`},
		{"tool the server hides", []string{"tools: [echo]", "tools: [delete_repo]"}, `consumer "team-c" lists tool "delete_repo" of MCP server "github", which the server's tool selector hides`},
	}
	for _, tc := range cases {
		m, err := LoadFiles(mcpFiles(t, tc.replace...))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if w := strings.Join(m.Warnings(), "\n"); !strings.Contains(w, tc.want) {
			t.Errorf("%s: warnings %s, want %q", tc.name, w, tc.want)
		}
	}
}

func TestMCPRoundTrip(t *testing.T) {
	m, err := LoadFiles(mcpFiles(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := MarshalDocument(Document{APIVersion: APIVersion, Kind: Kind, Spec: Spec{
		MCP: &MCPSpec{SessionSeed: m.MCPSessionSeed}, MCPServers: m.MCPServers}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "includeRegex") {
		t.Fatalf("unset selector fields are omitted:\n%s", b)
	}
	back, err := LoadFiles([]File{{Name: "a.yaml", Data: b}})
	if err != nil {
		t.Fatal(err)
	}
	if len(back.MCPServers) != 2 || back.MCPServers[0].Tools.Exclude[0] != "delete_repo" || back.MCPServers[1].PersonalToken != MCPTokenRequired {
		t.Fatalf("round trip: %+v", back.MCPServers)
	}
}

func TestMCPSeedRedacted(t *testing.T) {
	if s := (MCPSpec{SessionSeed: "secret-seed"}).LogValue().String(); strings.Contains(s, "secret-seed") {
		t.Fatalf("seed logged: %s", s)
	}
}

// A consumer with no key yet (made, its key not issued) is granted a server
// a gateway it may use serves: no warning that no gateway serves it (seen
// live 2026-12-03 — the grant read "allows nothing" until the key existed).
func TestMCPGrantWarningIgnoresMissingKeys(t *testing.T) {
	m, err := LoadFiles(mcpFiles(t, "      keys: [KEY_D]\n", "      keys: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(m.Warnings(), "\n"); strings.Contains(w, `consumer "team-d" may use MCP server`) {
		t.Fatalf("a keyless consumer's grant warned: %s", w)
	}
}
