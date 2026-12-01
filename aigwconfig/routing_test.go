package aigwconfig

import (
	"strings"
	"testing"
	"time"
)

// A model served by several providers: a priority (0 primary, then the
// fallbacks) and a weight within its priority each, and optionally the
// model's own name at that provider.
func TestModelProvidersValidation(t *testing.T) {
	ok := func() Gateway {
		return Gateway{Name: "gw", Hosts: []string{"llm.example.com"}, Models: []Model{{Model: "chat", Providers: []ModelProvider{
			{Provider: "openai", Model: "gpt-4o", Weight: 3}, {Provider: "azure", Weight: 1}, {Provider: "bedrock", Model: "anthropic.claude", Priority: 1},
		}}}}
	}
	cases := []struct {
		name    string
		mutate  func(g *Gateway)
		wantErr string
	}{
		{"valid", func(*Gateway) {}, ""},
		{"one provider in the list", func(g *Gateway) { g.Models[0].Providers = g.Models[0].Providers[:1] }, ""},
		{"both forms", func(g *Gateway) { g.Models[0].Provider = "openai" }, "provider or providers, not both"},
		{"neither form", func(g *Gateway) { g.Models[0].Providers = nil }, "provider is required"},
		{"entry without provider", func(g *Gateway) { g.Models[0].Providers[1].Provider = "" }, "providers[1]: provider is required"},
		{"same provider and model twice", func(g *Gateway) {
			g.Models[0].Providers = append(g.Models[0].Providers, ModelProvider{Provider: "openai", Model: "gpt-4o", Priority: 1})
		}, "listed more than once"},
		{"same provider, other model", func(g *Gateway) {
			g.Models[0].Providers = append(g.Models[0].Providers, ModelProvider{Provider: "openai", Model: "gpt-4o-mini", Priority: 1})
		}, ""},
		{"no primary", func(g *Gateway) {
			for i := range g.Models[0].Providers {
				g.Models[0].Providers[i].Priority = 1
			}
		}, "priority 0"},
		{"priority range", func(g *Gateway) { g.Models[0].Providers[2].Priority = 5 }, "priority 5: 0 to 4"},
		{"weight range", func(g *Gateway) { g.Models[0].Providers[0].Weight = 101 }, "weight 101: 1 to 100"},
		{"negative weight", func(g *Gateway) { g.Models[0].Providers[0].Weight = -1 }, "weight -1"},
		{"too many", func(g *Gateway) {
			for i := 0; i < 6; i++ {
				g.Models[0].Providers = append(g.Models[0].Providers, ModelProvider{Provider: "p" + string(rune('a'+i))})
			}
		}, "at most 8 providers"},
		{"failover retryOn", func(g *Gateway) { g.Failover = &Failover{RetryOn: []string{"5xx", "4xx"}} }, `retryOn "4xx"`},
		{"failover numRetries", func(g *Gateway) { g.Failover = &Failover{NumRetries: 6} }, "numRetries 6: 0 to 5"},
		{"failover idle", func(g *Gateway) { g.Failover = &Failover{PerTryIdleTimeout: "soon"} }, "perTryIdleTimeout"},
		{"failover idle range", func(g *Gateway) { g.Failover = &Failover{PerTryIdleTimeout: "100ms"} }, "1s to 10m"},
		{"outlier without ejection", func(g *Gateway) { g.Failover = &Failover{Outlier: &Outlier{ConsecutiveErrors: 3}} }, "ejection"},
		{"outlier off", func(g *Gateway) { g.Failover = &Failover{Outlier: &Outlier{}} }, ""},
		{"failover valid", func(g *Gateway) {
			g.Failover = &Failover{RetryOn: []string{"5xx"}, NumRetries: 2, PerTryIdleTimeout: "60s", Outlier: &Outlier{ConsecutiveErrors: 5, Ejection: "1m"}}
		}, ""},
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

func TestModelCandidatesAndBackendNames(t *testing.T) {
	single := Model{Model: "gpt-4o", Provider: "openai"}
	if c := single.Candidates(); len(c) != 1 || c[0].Provider != "openai" || c[0].Weight != 1 || single.Pooled() {
		t.Fatalf("one provider: %+v pooled=%v", c, single.Pooled())
	}
	pooled := Model{Model: "chat", Providers: []ModelProvider{{Provider: "openai"}, {Provider: "bedrock", Model: "anthropic.claude-x", Priority: 1}}}
	c := pooled.Candidates()
	if !pooled.Pooled() || len(c) != 2 || c[0].Weight != 1 {
		t.Fatalf("pooled: %+v", c)
	}
	// a provider's own entry keeps the provider's backend; an entry naming
	// its model is a backend of its own, which still bills the provider
	if c[0].BackendName() != "openai" || c[1].BackendName() != "bedrock~anthropic.claude-x" {
		t.Fatalf("backend names %q %q", c[0].BackendName(), c[1].BackendName())
	}
	if ProviderOfBackend("bedrock~anthropic.claude-x") != "bedrock" || ProviderOfBackend("openai") != "openai" {
		t.Fatal("ProviderOfBackend")
	}
	// one provider naming its own model is a pool too (its own backend)
	if !(Model{Model: "chat", Providers: []ModelProvider{{Provider: "openai", Model: "gpt-4o"}}}).Pooled() {
		t.Fatal("a named model needs its own backend")
	}
}

// Review 8 / phase 0 (d): the usage metrics carry the model as the provider
// was asked for it (gen_ai_request_model is the overridden name), so a
// price is looked up by that name: an entry's own model, else the
// provider's modelNameOverride, else the client's name.
func TestProviderModelName(t *testing.T) {
	m := &Merged{Providers: []Provider{{Name: "openai"}, {Name: "azure", ModelNameOverride: "gpt4o-prod"}}}
	for _, tc := range []struct {
		entry  ModelProvider
		client string
		want   string
	}{
		{ModelProvider{Provider: "openai"}, "chat", "chat"},
		{ModelProvider{Provider: "openai", Model: "gpt-4o"}, "chat", "gpt-4o"},
		{ModelProvider{Provider: "azure"}, "chat", "gpt4o-prod"},
		{ModelProvider{Provider: "azure", Model: "gpt-4.1"}, "chat", "gpt-4.1"},
	} {
		if got := m.ProviderModel(tc.entry, tc.client); got != tc.want {
			t.Errorf("%+v %q: %q, want %q", tc.entry, tc.client, got, tc.want)
		}
	}
}

func TestEffectiveFailover(t *testing.T) {
	g := Gateway{}
	f := g.EffectiveFailover()
	if strings.Join(f.RetryOn, ",") != "connect-failure,5xx,429" || f.Outlier == nil || f.Outlier.ConsecutiveErrors != 3 || f.Outlier.Ejection != "30s" {
		t.Fatalf("defaults: %+v %+v", f, f.Outlier)
	}
	three := Model{Model: "chat", Providers: []ModelProvider{{Provider: "a"}, {Provider: "b"}, {Provider: "c", Priority: 1}}}
	if n := f.RetriesFor(three); n != 2 {
		t.Fatalf("retries for 3 candidates: %d", n)
	}
	g.Failover = &Failover{NumRetries: 1, Outlier: &Outlier{}}
	f = g.EffectiveFailover()
	if f.RetriesFor(three) != 1 || f.Outlier != nil {
		t.Fatalf("explicit: %+v", f)
	}
	if d, _ := time.ParseDuration((&Failover{PerTryIdleTimeout: "90s"}).PerTryIdleTimeout); d != 90*time.Second {
		t.Fatal("duration form")
	}
}

func TestPooledModelReferencesKnownProviders(t *testing.T) {
	dir := writeFiles(t, map[string]string{"00.yaml": `apiVersion: ai.elchi.io/v1
kind: AIGatewayConfig
spec:
  providers:
    - {name: openai, type: openai, credentials: {apiKey: k}}
  gateways:
    - name: gw
      hosts: [llm.example.com]
      models:
        - model: chat
          providers:
            - {provider: openai}
            - {provider: nowhere, priority: 1}
`})
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), `unknown provider "nowhere"`) {
		t.Fatalf("err = %v", err)
	}
}

// A model mixing a native anthropic provider (Messages API only) with
// OpenAI-format ones fails on half the paths: said once per model.
func TestPooledModelMixingAnthropicWarns(t *testing.T) {
	m := &Merged{
		Providers: []Provider{{Name: "openai", Type: ProviderOpenAI}, {Name: "claude", Type: ProviderAnthropic}},
		Gateways: []Gateway{{Name: "gw", Models: []Model{{Model: "chat", Providers: []ModelProvider{
			{Provider: "openai"}, {Provider: "claude", Model: "claude-sonnet", Priority: 1}}}}}},
	}
	w := m.Warnings()
	found := false
	for _, s := range w {
		if strings.Contains(s, `model "chat" of gateway "gw" mixes`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings %q", w)
	}
}

// A cost-limited consumer is refused a model unless every provider that may
// serve it is priced — under the name that provider is asked for (the one
// its usage is billed by), not the client's.
func TestPooledModelPriceWarnings(t *testing.T) {
	m := &Merged{
		Providers: []Provider{{Name: "openai", Type: ProviderOpenAI}, {Name: "backup", Type: ProviderAWSAnthropic}},
		Gateways: []Gateway{{Name: "keyed", RequireKey: true, Models: []Model{{Model: "chat", Providers: []ModelProvider{
			{Provider: "openai", Model: "gpt-4o"}, {Provider: "backup", Model: "claude-x", Priority: 1}}}}}},
		Consumers: []Consumer{{Name: "c1", Keys: []string{KeyHash("sk-elchi-x")}, Quota: &Quota{CostPerDay: 1}}},
		Pricing:   []Price{{Model: "gpt-4o", InputPerMTok: 1, OutputPerMTok: 1}},
	}
	w := strings.Join(m.Warnings(), "\n")
	if !strings.Contains(w, `model "chat" (provider "backup", asked for "claude-x") of gateway "keyed" has no price`) {
		t.Fatalf("the unpriced fallback is not named:\n%s", w)
	}
	if strings.Contains(w, `provider "openai"`) {
		t.Fatalf("a priced provider warned:\n%s", w)
	}
}
