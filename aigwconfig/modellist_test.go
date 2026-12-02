package aigwconfig

import "testing"

// The model lists Envoy answers /v1/models and /anthropic/v1/models with
// (elchi-backend generates a direct response per gateway): byte for byte
// what the upstream extproc v1.3.0 answers (proven 2026-12-02:
// {"data":[{"id":"chat-b","created":1735689600,"object":"model","owned_by":"openai"}],"object":"list"}).
func TestModelLists(t *testing.T) {
	m := &Merged{Providers: []Provider{{Name: "p", Type: ProviderOpenAI}, {Name: "c", Type: ProviderAWSAnthropic}}}
	g := &Gateway{Name: "gw", Models: []Model{
		{Model: "chat-b", Provider: "p"},
		{Model: "claude", Provider: "c", OwnedBy: "anthropic"},
		{Model: "pooled", Providers: []ModelProvider{{Provider: "c", Priority: 1}, {Provider: "p", Priority: 0}}},
	}}
	openai, anthropic := m.ModelLists(g)
	if want := `{"data":[{"id":"chat-b","created":1735689600,"object":"model","owned_by":"openai"},` +
		`{"id":"claude","created":1735689600,"object":"model","owned_by":"anthropic"},` +
		`{"id":"pooled","created":1735689600,"object":"model","owned_by":"openai"}],"object":"list"}`; string(openai) != want {
		t.Fatalf("openai\n got %s\nwant %s", openai, want)
	}
	if want := `{"data":[{"id":"chat-b","type":"model","display_name":"chat-b","created_at":"2025-01-01T00:00:00Z"},` +
		`{"id":"claude","type":"model","display_name":"claude","created_at":"2025-01-01T00:00:00Z"},` +
		`{"id":"pooled","type":"model","display_name":"pooled","created_at":"2025-01-01T00:00:00Z"}],` +
		`"first_id":"chat-b","has_more":false,"last_id":"pooled"}`; string(anthropic) != want {
		t.Fatalf("anthropic\n got %s\nwant %s", anthropic, want)
	}
	empty, emptyA := m.ModelLists(&Gateway{Name: "none"})
	if string(empty) != `{"data":[],"object":"list"}` || string(emptyA) != `{"data":[],"has_more":false}` {
		t.Fatalf("empty: %s %s", empty, emptyA)
	}
}
