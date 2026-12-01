package aigwconfig

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// LoadFiles must reach exactly the configuration Load reaches from a
// directory holding the same bytes: the backend validates with LoadFiles,
// the sidecar applies with Load, and the courier confirms the push by the
// version both compute.
func TestLoadFilesMatchesLoad(t *testing.T) {
	files := map[string]string{
		"00-providers.yaml": validDoc,
		"gw-internal.yaml":  gatewayDoc("internal", "[llm.internal.example.com]", "gpt-4o", "openai-prod"),
	}
	fromDir, err := Load(writeFiles(t, files))
	if err != nil {
		t.Fatal(err)
	}
	var set []File
	for name, content := range files {
		set = append(set, File{Name: name, Data: []byte(content)})
	}
	fromMem, err := LoadFiles(set)
	if err != nil {
		t.Fatal(err)
	}
	if fromDir.ShortVersion() != fromMem.ShortVersion() {
		t.Fatalf("version: dir %s, memory %s", fromDir.ShortVersion(), fromMem.ShortVersion())
	}
	if !reflect.DeepEqual(fromDir.Summaries(), fromMem.Summaries()) {
		t.Fatalf("summaries differ:\n dir %+v\n mem %+v", fromDir.Summaries(), fromMem.Summaries())
	}
	if want := []string{"00-providers.yaml", "gw-internal.yaml"}; !reflect.DeepEqual(fromMem.Sources, want) {
		t.Fatalf("sources = %v, want %v (name order, whatever the input order)", fromMem.Sources, want)
	}
}

func TestLoadFilesIgnoresWhatLoadIgnores(t *testing.T) {
	m, err := LoadFiles([]File{
		{Name: "gw-public.yaml.tmp", Data: []byte("not: [valid")},
		{Name: ".hidden.yaml", Data: []byte("not: [valid")},
		{Name: "notes.txt", Data: []byte("anything")},
		{Name: "00-providers.yaml", Data: []byte(validDoc)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Sources) != 1 {
		t.Fatalf("sources = %v, want only the yaml file", m.Sources)
	}
	if _, err := LoadFiles([]File{{Name: "x.tmp", Data: []byte(validDoc)}}); !errors.Is(err, ErrEmptyConfigDir) {
		t.Fatalf("only ignored files: err = %v, want ErrEmptyConfigDir", err)
	}
	if _, err := LoadFiles(nil); !errors.Is(err, ErrEmptyConfigDir) {
		t.Fatalf("empty set: err = %v, want ErrEmptyConfigDir", err)
	}
}

func TestLoadFilesAggregatesErrorsWithNames(t *testing.T) {
	_, err := LoadFiles([]File{
		{Name: "a.yaml", Data: []byte("spec: {unknownField: 1}")},
		{Name: "b.yaml", Data: []byte("spec: [")},
	})
	if err == nil {
		t.Fatal("want an error")
	}
	for _, name := range []string{"a.yaml", "b.yaml"} {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("error %q does not name %s", err, name)
		}
	}
}

// A document built in code, marshalled, then loaded must be the same
// configuration — including the distinctions that only exist as nil versus
// empty (redact.builtin: nil = every detector, [] = none).
func TestMarshalDocumentRoundTrip(t *testing.T) {
	rate := 0.25
	none := []string{}
	doc := Document{
		APIVersion: APIVersion,
		Kind:       Kind,
		Metadata:   Metadata{Name: "round-trip"},
		Spec: Spec{
			Providers: []Provider{
				{Name: "openai-prod", Type: ProviderOpenAI, PathPrefix: "v1", Credentials: Credentials{APIKey: "sk-not-real"},
					Headers: &HeaderMutation{Set: []Header{{Name: "x-team", Value: "a"}}, Remove: []string{"x-drop"}}},
				{Name: "bedrock", Type: ProviderAWSBedrock, Credentials: Credentials{AWS: &AWSCredentials{Region: "eu-west-1"}}},
				{Name: "vertex", Type: ProviderGCPVertexAI, Credentials: Credentials{GCP: &GCPCredentials{Region: "europe-west4", ProjectName: "p"}}},
			},
			Gateways: []Gateway{
				{Name: "public", Hosts: []string{"llm.example.com", "*.llm.example.com"},
					Models:  []Model{{Model: "gpt-4o", Provider: "openai-prod", OwnedBy: "openai"}},
					Limits:  []Limit{{MetadataKey: "weighted", Type: LimitCEL, CEL: "output_tokens * 4u"}},
					Capture: &GatewayCapture{Level: CaptureMetadata, SampleRate: &rate, Redact: &RedactSpec{Builtin: none}}},
				{Name: "fallback", Models: []Model{{Model: "claude", Provider: "bedrock"}},
					Capture: &GatewayCapture{Level: CaptureMetadata, Redact: &RedactSpec{Patterns: []string{`ACME-\d+`}}}},
			},
			Limits: []Limit{{MetadataKey: "llm_total_tokens", Type: LimitTotalToken}},
		},
	}
	raw, err := MarshalDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	m, err := LoadFiles([]File{{Name: "00-all.yaml", Data: raw}})
	if err != nil {
		t.Fatalf("marshalled document does not load: %v\n%s", err, raw)
	}
	if !reflect.DeepEqual(m.Providers, doc.Spec.Providers) || !reflect.DeepEqual(m.Gateways, doc.Spec.Gateways) ||
		!reflect.DeepEqual(m.Limits, doc.Spec.Limits) {
		t.Fatalf("round trip changed the config:\n%s", raw)
	}
	if got := m.Gateways[0].EffectiveCapture().Builtin; len(got) != 0 {
		t.Fatalf("builtin [] must stay 'no detectors', got %v", got)
	}
	if got := m.Gateways[1].EffectiveCapture().Builtin; len(got) != len(BuiltinRedactors) {
		t.Fatalf("builtin unset must stay 'every detector', got %v", got)
	}
}

// The empty set the backend pushes for a project without AI gateway config
// is a valid (empty) configuration, not an empty directory.
func TestMarshalEmptyDocumentIsValid(t *testing.T) {
	raw, err := MarshalDocument(Document{APIVersion: APIVersion, Kind: Kind})
	if err != nil {
		t.Fatal(err)
	}
	m, err := LoadFiles([]File{{Name: "00-providers.yaml", Data: raw}})
	if err != nil {
		t.Fatalf("empty document: %v\n%s", err, raw)
	}
	if len(m.Providers)+len(m.Gateways) != 0 {
		t.Fatalf("empty document loaded content: %+v", m)
	}
}
