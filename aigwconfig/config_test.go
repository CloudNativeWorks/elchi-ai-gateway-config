package aigwconfig

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

const validDoc = `apiVersion: ai.elchi.io/v1
kind: AIGatewayConfig
metadata:
  name: test
spec:
  providers:
    - name: openai-prod
      type: openai
      pathPrefix: v1
      credentials:
        apiKey: sk-test-not-a-real-key
  gateways:
    - name: public
      hosts: [LLM.example.com]
      models:
        - model: gpt-4o
          provider: openai-prod
  limits:
    - metadataKey: llm_output_tokens
      type: OutputToken
`

// gatewayDoc is a document carrying only one gateway (providers come from
// another document), the shape the backend pushes one file per gateway in.
func gatewayDoc(name, hosts, model, provider string) string {
	return `apiVersion: ai.elchi.io/v1
kind: AIGatewayConfig
spec:
  gateways:
    - name: ` + name + `
      hosts: ` + hosts + `
      models:
        - model: ` + model + `
          provider: ` + provider + `
`
}

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLoadValid(t *testing.T) {
	dir := writeFiles(t, map[string]string{"gw.yaml": validDoc})
	m, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(m.Providers) != 1 || m.Providers[0].Name != "openai-prod" {
		t.Fatalf("providers = %+v", m.Providers)
	}
	sum := m.Summaries()
	if len(sum) != 1 || sum[0].Name != "public" || len(sum[0].Models) != 1 || sum[0].Models[0] != "gpt-4o" {
		t.Fatalf("summaries = %+v", sum)
	}
	if sum[0].Hosts[0] != "llm.example.com" {
		t.Fatalf("hosts must be lower-cased: %+v", sum[0])
	}
	if len(m.Sources) != 1 || filepath.Base(m.Sources[0]) != "gw.yaml" {
		t.Fatalf("sources = %v", m.Sources)
	}
	if len(m.ShortVersion()) != 12 {
		t.Fatalf("short version = %q", m.ShortVersion())
	}
}

func TestLoadEmptyAndMissingDir(t *testing.T) {
	if _, err := Load(t.TempDir()); !errors.Is(err, ErrEmptyConfigDir) {
		t.Fatalf("empty dir: err = %v, want ErrEmptyConfigDir", err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "nope")); !errors.Is(err, ErrEmptyConfigDir) {
		t.Fatalf("missing dir: err = %v, want ErrEmptyConfigDir", err)
	}
}

func TestLoadSkipsTmpAndDotfiles(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"gw.yaml":      validDoc,
		"gw.yaml.tmp":  "garbage: [",
		".hidden.yaml": "garbage: [",
		"notes.txt":    "not yaml",
	})
	if _, err := Load(dir); err != nil {
		t.Fatalf("Load: %v", err)
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	doc := strings.Replace(validDoc, "metadata:", "unknownField: 1\nmetadata:", 1)
	dir := writeFiles(t, map[string]string{"gw.yaml": doc})
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "unknownField") {
		t.Fatalf("err = %v, want unknown-field rejection", err)
	}
}

func TestLoadEnvelope(t *testing.T) {
	doc := strings.Replace(validDoc, "ai.elchi.io/v1", "ai.elchi.io/v2", 1)
	dir := writeFiles(t, map[string]string{"gw.yaml": doc})
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "apiVersion") {
		t.Fatalf("err = %v, want apiVersion error", err)
	}
}

func TestLoadCrossFileDuplicateProvider(t *testing.T) {
	dir := writeFiles(t, map[string]string{"a.yaml": validDoc, "b.yaml": validDoc})
	_, err := Load(dir)
	if err == nil || !strings.Contains(err.Error(), "declared more than once") {
		t.Fatalf("err = %v, want duplicate-provider error", err)
	}
}

func TestLoadUnknownModelProvider(t *testing.T) {
	doc := strings.Replace(validDoc, "provider: openai-prod", "provider: missing", 1)
	dir := writeFiles(t, map[string]string{"gw.yaml": doc})
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "unknown provider") {
		t.Fatalf("err = %v, want unknown-provider error", err)
	}
}

func TestLoadMultiDocument(t *testing.T) {
	second := `apiVersion: ai.elchi.io/v1
kind: AIGatewayConfig
spec:
  providers:
    - name: anthropic-prod
      type: anthropic
      credentials:
        apiKey: sk-ant-test
  gateways:
    - name: internal
      hosts: [ai.corp.local]
      models:
        - model: claude-sonnet-4-5
          provider: anthropic-prod
        - model: gpt-4o
          provider: openai-prod
`
	dir := writeFiles(t, map[string]string{"gw.yaml": validDoc + "---\n" + second})
	m, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(m.Providers) != 2 || len(m.Gateways) != 2 {
		t.Fatalf("merged = %d providers, %d gateways", len(m.Providers), len(m.Gateways))
	}
}

func TestLoadGatewayPerFile(t *testing.T) {
	providers := `apiVersion: ai.elchi.io/v1
kind: AIGatewayConfig
spec:
  providers:
    - name: openai
      type: openai
      credentials:
        apiKey: sk-test
`
	dir := writeFiles(t, map[string]string{
		"00-providers.yaml": providers,
		"public.yaml":       gatewayDoc("public", "[llm.example.com, \"*.llm.example.com\"]", "gpt-4o", "openai"),
		"internal.yaml":     gatewayDoc("internal", "[ai.corp.local]", "gpt-4o", "openai"),
		"fallback.yaml":     gatewayDoc("fallback", "[]", "gpt-4o-mini", "openai"),
	})
	m, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(m.Gateways) != 3 {
		t.Fatalf("gateways = %d", len(m.Gateways))
	}
	// a gateway with no hosts is reachable only as a listener's default
	// gateway (elchi binds gateways to listeners; 2026-12-02)
	if g := m.Gateways[0]; g.Name != "fallback" || len(g.Hosts) != 0 {
		t.Fatalf("gateways[0] = %+v", g)
	}
}

func TestLoadGatewayCrossFileRules(t *testing.T) {
	providers := `apiVersion: ai.elchi.io/v1
kind: AIGatewayConfig
spec:
  providers:
    - name: openai
      type: openai
      credentials:
        apiKey: sk-test
`
	cases := []struct {
		name    string
		a, b    string
		wantErr string
	}{
		{"duplicate host across gateways (case-insensitive)",
			gatewayDoc("a", "[llm.example.com]", "m", "openai"),
			gatewayDoc("b", "[LLM.Example.com]", "m", "openai"),
			`host "llm.example.com" is claimed by both gateway "a" and gateway "b"`},
		{"star is not a host: a listener names its default gateway",
			gatewayDoc("a", "[]", "m", "openai"),
			gatewayDoc("b", "[\"*\"]", "m", "openai"),
			`"*" is not a host`},
		{"duplicate gateway name",
			gatewayDoc("a", "[x.example.com]", "m", "openai"),
			gatewayDoc("a", "[y.example.com]", "m", "openai"),
			`gateway "a" is declared more than once`},
		{"unknown provider",
			gatewayDoc("a", "[x.example.com]", "m", "openai"),
			gatewayDoc("b", "[y.example.com]", "m", "missing"),
			`gateway "b": model "m" references unknown provider "missing"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeFiles(t, map[string]string{"00-p.yaml": providers, "a.yaml": tc.a, "b.yaml": tc.b})
			if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestGatewayValidation(t *testing.T) {
	ok := func() Gateway {
		return Gateway{Name: "gw", Hosts: []string{"llm.example.com"}, Models: []Model{{Model: "m", Provider: "p"}}}
	}
	cases := []struct {
		name    string
		mutate  func(g *Gateway)
		wantErr string
	}{
		{"valid exact", func(*Gateway) {}, ""},
		{"valid wildcard", func(g *Gateway) { g.Hosts = []string{"*.example.com"} }, ""},
		{"star is not a host", func(g *Gateway) { g.Hosts = []string{"*"} }, `"*" is not a host`},
		{"no hosts (a listener's default only)", func(g *Gateway) { g.Hosts = nil }, ""},
		{"no models is allowed", func(g *Gateway) { g.Models = nil }, ""},
		{"bad name", func(g *Gateway) { g.Name = "Public GW" }, "DNS-label"},
		{"port", func(g *Gateway) { g.Hosts = []string{"llm.example.com:8443"} }, "bare host name"},
		{"trailing dot", func(g *Gateway) { g.Hosts = []string{"llm.example.com."} }, "end with a dot"},
		{"inner wildcard", func(g *Gateway) { g.Hosts = []string{"api.*.example.com"} }, "not a valid DNS label"},
		{"star mixed", func(g *Gateway) { g.Hosts = []string{"*", "llm.example.com"} }, `"*" is not a host`},
		{"duplicate host", func(g *Gateway) { g.Hosts = []string{"a.example.com", "A.example.com"} }, "listed more than once"},
		{"duplicate model", func(g *Gateway) { g.Models = append(g.Models, Model{Model: "m", Provider: "q"}) }, `model "m" is declared more than once`},
		{"model needs provider", func(g *Gateway) { g.Models[0].Provider = "" }, "provider is required"},
		{"duplicate limit key", func(g *Gateway) {
			g.Limits = []Limit{{MetadataKey: "k", Type: LimitOutputToken}, {MetadataKey: "k", Type: LimitInputToken}}
		}, `metadataKey "k" is declared more than once`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := ok()
			tc.mutate(&g)
			err := g.validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("validate: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestEmptySpecIsValid(t *testing.T) {
	// The backend clears a project by pushing a document with no gateways
	// (the twin of shield's "off" file); it must load and render as empty.
	dir := writeFiles(t, map[string]string{"00-empty.yaml": "apiVersion: ai.elchi.io/v1\nkind: AIGatewayConfig\nspec: {}\n"})
	m, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(m.Gateways) != 0 || len(m.Providers) != 0 {
		t.Fatalf("merged = %+v", m)
	}
}

func TestLoadRejectsLegacyFlatSchema(t *testing.T) {
	legacy := "apiVersion: ai.elchi.io/v1\nkind: AIGatewayConfig\nproviders: []\n"
	dir := writeFiles(t, map[string]string{"gw.yaml": legacy})
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "providers") {
		t.Fatalf("err = %v, want the pre-gateway flat schema rejected", err)
	}
}

func TestProviderValidation(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(p *Provider)
		wantErr string
	}{
		{"bad name", func(p *Provider) { p.Name = "Bad Name" }, "DNS-label"},
		{"unknown type", func(p *Provider) { p.Type = "watsonx" }, "unknown type"},
		{"missing api key", func(p *Provider) { p.Credentials = Credentials{} }, "apiKey is required"},
		{"wrong variant", func(p *Provider) {
			p.Credentials = Credentials{APIKey: "k", AWS: &AWSCredentials{CredentialFile: "x", Region: "r"}}
		}, "takes only credentials.apiKey"},
		{"azure needs apiVersion", func(p *Provider) {
			p.Type = ProviderAzureOpenAI
			p.APIVersion = ""
		}, "apiVersion is required"},
		{"aws needs region", func(p *Provider) {
			p.Type = ProviderAWSBedrock
			p.Credentials = Credentials{AWS: &AWSCredentials{CredentialFile: "x"}}
		}, "credentials.aws"},
		{"gcp complete", func(p *Provider) {
			p.Type = ProviderGCPVertexAI
			p.Credentials = Credentials{GCP: &GCPCredentials{AccessToken: "t", Region: "r", ProjectName: "p"}}
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Provider{Name: "ok", Type: ProviderOpenAI, Credentials: Credentials{APIKey: "k"}}
			tc.mutate(&p)
			err := p.validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("validate: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestLimitCELCoupling(t *testing.T) {
	d := Document{APIVersion: APIVersion, Kind: Kind, Spec: Spec{Limits: []Limit{{MetadataKey: "k", Type: LimitCEL}}}}
	if err := d.validate(); err == nil || !strings.Contains(err.Error(), "cel must be set") {
		t.Fatalf("err = %v, want cel coupling error", err)
	}
	d.Spec.Limits[0].CEL = "input_tokens * 2u"
	if err := d.validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

func TestHashIgnoresSourceNames(t *testing.T) {
	a, err := Load(writeFiles(t, map[string]string{"a.yaml": validDoc}))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Load(writeFiles(t, map[string]string{"renamed.yaml": validDoc}))
	if err != nil {
		t.Fatal(err)
	}
	if a.Hash() != b.Hash() {
		t.Fatal("hash should not depend on file names")
	}
}

func TestCostCELMatchesUpstreamRules(t *testing.T) {
	for _, tc := range []struct {
		expr    string
		wantErr string
	}{
		{"input_tokens + output_tokens * 4u", ""},
		{"model == 'gpt-4o' ? total_tokens * 2u : total_tokens", ""},
		{"int(output_tokens) - 5", "negative"},           // evaluates to -5 with dummy zeros
		{"input_tokens + output_tokens * 4", "overload"}, // uint * int, rejected upstream
		{"'a string'", "not an integer"},
		{"unknown_var + 1u", "undeclared"},
	} {
		err := checkCostCEL(tc.expr)
		if tc.wantErr == "" {
			if err != nil {
				t.Errorf("%q: %v", tc.expr, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%q: err = %v, want %q", tc.expr, err, tc.wantErr)
		}
	}
}

func TestProviderIdentityOptional(t *testing.T) {
	// VM identity: AWS default chain / GCP ADC — only region/project needed.
	for _, p := range []Provider{
		{Name: "bedrock", Type: ProviderAWSBedrock, Credentials: Credentials{AWS: &AWSCredentials{Region: "eu-west-1"}}},
		{Name: "awsoai", Type: ProviderAWSOpenAI, Credentials: Credentials{AWS: &AWSCredentials{Region: "us-east-1"}}},
		{Name: "vertex", Type: ProviderGCPVertexAI, Credentials: Credentials{GCP: &GCPCredentials{Region: "us-central1", ProjectName: "p"}}},
	} {
		if err := p.validate(); err != nil {
			t.Errorf("%s: %v", p.Name, err)
		}
	}
	bad := Provider{Name: "b", Type: ProviderAWSBedrock, Credentials: Credentials{AWS: &AWSCredentials{Region: "r", CredentialFile: "not an ini"}}}
	if err := bad.validate(); err == nil || !strings.Contains(err.Error(), "shared-credentials") {
		t.Fatalf("malformed AWS credential file: err = %v", err)
	}
	good := Provider{Name: "b", Type: ProviderAWSBedrock, Credentials: Credentials{AWS: &AWSCredentials{Region: "r",
		CredentialFile: "[default]\naws_access_key_id = AKIA\naws_secret_access_key = s\n"}}}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	m := &Merged{Providers: []Provider{{Name: "v", Type: ProviderGCPVertexAI, Credentials: Credentials{GCP: &GCPCredentials{AccessToken: "ya29", Region: "r", ProjectName: "p"}}}}}
	if w := m.Warnings(); len(w) != 1 || !strings.Contains(w[0], "expires") {
		t.Fatalf("static GCP token must warn: %v", w)
	}
}

func TestCaptureValidationAndDefaults(t *testing.T) {
	g := Gateway{Name: "gw"}
	if p := g.EffectiveCapture(); p.Level != CaptureMetadata || p.SampleRate != 1 || p.RetentionDays != 7 || len(p.Builtin) != len(BuiltinRedactors) {
		t.Fatalf("defaults = %+v", p)
	}
	half := 0.5
	g.Capture = &GatewayCapture{Level: CaptureFull, SampleRate: &half, Redact: &RedactSpec{Builtin: []string{}, Patterns: []string{"x+"}}}
	if p := g.EffectiveCapture(); p.Level != CaptureFull || p.SampleRate != 0.5 || len(p.Builtin) != 0 || len(p.Patterns) != 1 {
		t.Fatalf("explicit = %+v (an explicit empty builtin list disables detectors)", p)
	}
	bad := -0.1
	for _, c := range []GatewayCapture{
		{Level: "verbose"},
		{SampleRate: &bad},
		{MaxContentBytes: 10},
		{RetentionDays: 400},
		{Redact: &RedactSpec{Builtin: []string{"ssn"}}},
		{Redact: &RedactSpec{Patterns: []string{"("}}},
	} {
		if err := c.validate(); err == nil {
			t.Errorf("capture %+v must be rejected", c)
		}
	}
}

func TestFullCaptureNeedsRecipients(t *testing.T) {
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // the request log's keys are X25519 (validate.go)
	if err != nil {
		t.Fatal(err)
	}
	full := `apiVersion: ai.elchi.io/v1
kind: AIGatewayConfig
spec:
  providers:
    - {name: openai, type: openai, credentials: {apiKey: sk}}
  gateways:
    - name: gw
      hosts: [a.example.com]
      models: [{model: m, provider: openai}]
      capture: {level: full}
`
	if _, err := Load(writeFiles(t, map[string]string{"gw.yaml": full})); err == nil || !strings.Contains(err.Error(), "recipients is empty") {
		t.Fatalf("full capture without recipients: err = %v", err)
	}
	withKey := full + "  capture:\n    recipients: [" + id.Recipient().String() + "]\n"
	m, err := Load(writeFiles(t, map[string]string{"gw.yaml": withKey}))
	if err != nil {
		t.Fatalf("full capture with a recipient: %v", err)
	}
	if len(m.Recipients) != 1 || m.Summaries()[0].Capture != CaptureFull {
		t.Fatalf("merged = %+v", m.Summaries())
	}
	badKey := full + "  capture:\n    recipients: [age1notakey]\n"
	if _, err := Load(writeFiles(t, map[string]string{"gw.yaml": badKey})); err == nil || !strings.Contains(err.Error(), "not an age X25519") {
		t.Fatalf("bad recipient: err = %v", err)
	}
}

func TestLooseConfDFilePermissionsWarn(t *testing.T) {
	dir := writeFiles(t, map[string]string{"gw.yaml": validDoc})
	if err := os.Chmod(filepath.Join(dir, "gw.yaml"), 0o640); err != nil {
		t.Fatal(err)
	}
	m, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	w := strings.Join(m.Warnings(), "\n")
	if !strings.Contains(w, "chmod 0600") {
		t.Fatalf("warnings = %q", w)
	}
}
