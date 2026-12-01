package aigwconfig

import (
	"strings"
	"testing"
)

func boolp(b bool) *bool { return &b }

// The project's sensitive-data policy is set once (00-providers.yaml); a
// gateway overrides it type by type, adds custom types and allow-list
// entries, and may change the scope and the scan bound.
func TestEffectiveSensitive(t *testing.T) {
	m := &Merged{Sensitive: &SensitivePolicy{
		Types: map[string]SensitiveRule{
			"credit_card": {Action: SensitiveBlock},
			"email":       {Action: SensitiveFlag},
			"phone":       {Action: SensitiveFlag, LogMask: boolp(false)},
		},
		Custom: []CustomSensitive{{Name: "employee_no", Pattern: `EMP-\d{6}`, SensitiveRule: SensitiveRule{Action: SensitiveBlock}}},
		Allow:  &SensitiveAllow{EmailDomains: []string{"firma.com.tr"}},
	}}
	g := &Gateway{Name: "internal", Sensitive: &SensitivePolicy{
		Types:  map[string]SensitiveRule{"email": {Action: SensitiveOff}},
		Custom: []CustomSensitive{{Name: "employee_no", Pattern: `EMP-\d{7}`, SensitiveRule: SensitiveRule{Action: SensitiveFlag}}},
		Allow:  &SensitiveAllow{Values: []string{"4111 1111 1111 1111"}},
		Scope:  SensitiveScopeAll,
	}}
	p := m.EffectiveSensitive(g)
	if p.Types["credit_card"].Action != SensitiveBlock || p.Types["email"].Action != SensitiveOff || p.Types["phone"].LogMask == nil {
		t.Fatalf("types %+v", p.Types)
	}
	if len(p.Custom) != 1 || p.Custom[0].Pattern != `EMP-\d{7}` {
		t.Fatalf("custom %+v", p.Custom)
	}
	if p.Allow == nil || len(p.Allow.EmailDomains) != 1 || len(p.Allow.Values) != 1 || p.Scope != SensitiveScopeAll {
		t.Fatalf("allow/scope %+v", p)
	}
	if m.Sensitive.Types["email"].Action != SensitiveFlag {
		t.Fatal("the project's policy was changed by the merge")
	}
	if !p.Active() || (&SensitivePolicy{Types: map[string]SensitiveRule{"email": {LogMask: boolp(false)}}}).Active() {
		t.Fatal("Active: a flag or block anywhere")
	}
	other := m.EffectiveSensitive(&Gateway{Name: "public"})
	if other.Types["email"].Action != SensitiveFlag {
		t.Fatalf("a gateway without an override has the project's: %+v", other.Types)
	}
	if none := (&Merged{}).EffectiveSensitive(&Gateway{Name: "x"}); none.Active() {
		t.Fatal("no policy is inactive")
	}
}

// The request log's old capture.redact maps onto the policy's log masking:
// a builtin list masks only what it names (secrets = every credential, tckn
// = tr_national_id); its patterns become custom types that only mask.
func TestLegacyRedactMapsToLogMask(t *testing.T) {
	m := &Merged{}
	g := &Gateway{Name: "g", Capture: &GatewayCapture{Level: CaptureFull, Redact: &RedactSpec{Builtin: []string{"tckn", "secrets"}, Patterns: []string{`ACME-\d+`}}}}
	p := m.EffectiveSensitive(g)
	if !p.Masks("tr_national_id") || !p.Masks("aws_access_key") || !p.Masks("jwt") || p.Masks("email") || p.Masks("credit_card") {
		t.Fatalf("%+v", p.Types)
	}
	if len(p.Custom) != 1 || p.Custom[0].Action != SensitiveOff || !p.Masks(p.Custom[0].Name) {
		t.Fatalf("%+v", p.Custom)
	}
	// an explicit logMask in the policy wins over the old list
	m.Sensitive = &SensitivePolicy{Types: map[string]SensitiveRule{"email": {LogMask: boolp(true)}}}
	if !m.EffectiveSensitive(g).Masks("email") {
		t.Fatal("explicit logMask lost")
	}
	if !(&Merged{}).EffectiveSensitive(&Gateway{Name: "x"}).Masks("email") {
		t.Fatal("every type is masked by default")
	}
}

func TestSensitiveValidation(t *testing.T) {
	bad := []SensitivePolicy{
		{Types: map[string]SensitiveRule{"ssn": {Action: SensitiveBlock}}},
		{Types: map[string]SensitiveRule{"email": {Action: "deny"}}},
		{Types: map[string]SensitiveRule{"email": {MinLikelihood: "certain"}}},
		{Types: map[string]SensitiveRule{"email": {MinCount: -1}}},
		{Custom: []CustomSensitive{{Name: "email", Pattern: "x"}}},
		{Custom: []CustomSensitive{{Name: "Bad Name", Pattern: "x"}}},
		{Custom: []CustomSensitive{{Name: "x1", Pattern: "("}}},
		{Custom: []CustomSensitive{{Name: "x1", Pattern: "a*"}}},
		{Custom: []CustomSensitive{{Name: "x1", Pattern: "a"}, {Name: "x1", Pattern: "b"}}},
		{Scope: "everything"},
		{MaxScanBytes: MaxSensitiveScanBytes + 1},
		{Allow: &SensitiveAllow{Values: []string{strings.Repeat("x", 300)}}},
	}
	for i, p := range bad {
		if p.validate() == nil {
			t.Errorf("policy %d accepted: %+v", i, p)
		}
	}
	good := SensitivePolicy{Types: map[string]SensitiveRule{"email": {Action: SensitiveFlag, MinLikelihood: "likely", MinCount: 2}},
		Custom: []CustomSensitive{{Name: "employee_no", Pattern: `EMP-\d{6}`, Keywords: []string{"sicil"}}}}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	if len(SensitiveTypes) != 15 {
		t.Fatalf("catalog %v", SensitiveTypes)
	}
}

// Loaded from conf.d: set once per configuration (a second file setting it
// is an error), on gateways as an override; round-trips through YAML.
func TestSensitiveLoadAndRoundTrip(t *testing.T) {
	doc := Document{APIVersion: APIVersion, Kind: Kind, Metadata: Metadata{Name: "providers"}, Spec: Spec{
		Providers: []Provider{{Name: "openai", Type: ProviderOpenAI, Credentials: Credentials{APIKey: "sk-test-not-real"}}},
		Gateways: []Gateway{{Name: "g", Models: []Model{{Model: "gpt-4o", Provider: "openai"}},
			Sensitive: &SensitivePolicy{Types: map[string]SensitiveRule{"email": {Action: SensitiveOff}}}}},
		Sensitive: &SensitivePolicy{Types: map[string]SensitiveRule{"credit_card": {Action: SensitiveBlock, LogMask: boolp(false)}}},
	}}
	b, err := MarshalDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	m, err := loadBytes(t, map[string][]byte{"00-providers.yaml": b})
	if err != nil {
		t.Fatal(err)
	}
	if m.Sensitive == nil || m.Sensitive.Types["credit_card"].Action != SensitiveBlock || *m.Sensitive.Types["credit_card"].LogMask {
		t.Fatalf("%+v", m.Sensitive)
	}
	if p := m.EffectiveSensitive(&m.Gateways[0]); p.Types["email"].Action != SensitiveOff {
		t.Fatalf("%+v", p)
	}
	second := Document{APIVersion: APIVersion, Kind: Kind, Metadata: Metadata{Name: "x"}, Spec: Spec{
		Sensitive: &SensitivePolicy{Types: map[string]SensitiveRule{"email": {Action: SensitiveFlag}}}}}
	b2, _ := MarshalDocument(second)
	if _, err := loadBytes(t, map[string][]byte{"00-providers.yaml": b, "10-more.yaml": b2}); err == nil || !strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("two policies: %v", err)
	}
}

func loadBytes(t *testing.T, files map[string][]byte) (*Merged, error) {
	t.Helper()
	var fs []File
	for n, b := range files {
		fs = append(fs, File{Name: n, Data: b})
	}
	return LoadFiles(fs)
}

func TestSensitiveWarnings(t *testing.T) {
	m := &Merged{Sensitive: &SensitivePolicy{Types: map[string]SensitiveRule{
		"generic_secret": {Action: SensitiveBlock},
		"tr_national_id": {Action: SensitiveBlock, MinLikelihood: "unlikely"},
	}}}
	w := strings.Join(m.Warnings(), "\n")
	if !strings.Contains(w, "generic_secret only flags") || !strings.Contains(w, "tr_national_id blocks from unlikely") {
		t.Fatal(w)
	}
}
