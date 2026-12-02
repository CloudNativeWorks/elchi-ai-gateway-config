package aigwconfig

import (
	"strings"
	"testing"
)

// Review 9 (red before the fix): a model of one entry naming its own model
// (provider~model) defaulted to one retry, which can only go back to the
// same provider: a provider already rate-limiting got the request twice.
// One candidate retries only when the gateway asks for retries.
func TestOneCandidateRetriesOnlyWhenAsked(t *testing.T) {
	one := Model{Model: "chat", Providers: []ModelProvider{{Provider: "a", Model: "x"}}}
	if n := (Failover{}).RetriesFor(one); n != 0 {
		t.Fatalf("one candidate, no retries asked: %d", n)
	}
	if n := (Failover{NumRetries: 2}).RetriesFor(one); n != 2 {
		t.Fatalf("asked for: %d", n)
	}
}

// Review 9 (red before the fix): every provider of a pooled model must be
// allowed for a consumer (a retry may go to any), so a consumer limited to
// providers [openai] lost model "chat" the moment a fallback was added —
// silently: the warnings said nothing.
func TestAFallbackOutsideAConsumersProvidersWarns(t *testing.T) {
	m := &Merged{
		Providers: []Provider{{Name: "openai", Type: ProviderOpenAI}, {Name: "backup", Type: ProviderOpenAI}},
		Gateways: []Gateway{{Name: "keyed", RequireKey: true, Models: []Model{
			{Model: "chat", Providers: []ModelProvider{{Provider: "openai"}, {Provider: "backup", Priority: 1}}},
			{Model: "solo", Provider: "openai"}}}},
		Consumers: []Consumer{
			{Name: "narrow", Keys: []string{KeyHash("sk-elchi-n")}, Providers: []string{"openai"}},
			{Name: "elsewhere", Keys: []string{KeyHash("sk-elchi-e")}, Providers: []string{"other"}},
			{Name: "wide", Keys: []string{KeyHash("sk-elchi-w")}},
		},
	}
	w := strings.Join(m.Warnings(), "\n")
	if !strings.Contains(w, `consumer "narrow" may not use provider "backup" of model "chat" (gateway "keyed")`) {
		t.Fatalf("not warned:\n%s", w)
	}
	for _, not := range []string{`consumer "wide"`, `"solo"`, `consumer "elsewhere" may not use provider "backup"`} {
		if strings.Contains(w, not) {
			t.Fatalf("warned about %s:\n%s", not, w)
		}
	}
}
