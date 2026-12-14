package aigwconfig

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

const consumersDoc = `apiVersion: ai.elchi.io/v1
kind: AIGatewayConfig
spec:
  consumers:
    - name: team-a
      keys: [KEY_A]
      gateways: [keyed]
      models: [gpt-4o]
      quota: { tokensPerDay: 1000, requestsPerMinute: 10, costPerMonth: 5.5 }
    - name: team-b
      keys: [KEY_B]
  pricing:
    - { model: gpt-4o, inputPerMTok: 2.5, outputPerMTok: 10 }
    - { provider: openai-prod, model: gpt-4o, inputPerMTok: 2, outputPerMTok: 8, cachedInputPerMTok: 1 }
`

const keyedGateway = `apiVersion: ai.elchi.io/v1
kind: AIGatewayConfig
spec:
  gateways:
    - name: keyed
      hosts: [keyed.example.com]
      requireKey: true
      models:
        - { model: gpt-4o, provider: openai-prod }
`

func consumerFiles(extra string) []File {
	doc := strings.NewReplacer("KEY_A", KeyHash("sk-elchi-a"), "KEY_B", KeyHash("sk-elchi-b")).Replace(consumersDoc)
	files := []File{{Name: "00-providers.yaml", Data: []byte(validDoc)}, {Name: "keyed.yaml", Data: []byte(keyedGateway)},
		{Name: "00-consumers.yaml", Data: []byte(doc)}}
	if extra != "" {
		files = append(files, File{Name: "zz.yaml", Data: []byte(extra)})
	}
	return files
}

func TestConsumersLoad(t *testing.T) {
	m, err := LoadFiles(consumerFiles(""))
	if err != nil {
		t.Fatal(err)
	}
	c, ok := m.Consumer(KeyHash("sk-elchi-a"))
	if !ok || c.Name != "team-a" || c.Quota.TokensPerDay != 1000 || !c.Quota.HasCost() {
		t.Fatalf("consumer by key hash: %+v %v", c, ok)
	}
	if _, ok := m.Consumer(KeyHash("sk-elchi-unknown")); ok {
		t.Fatal("an unknown key has no consumer")
	}
	if !c.Allows("keyed", "openai-prod", "gpt-4o") || c.Allows("keyed", "openai-prod", "gpt-4o-mini") || c.Allows("public", "openai-prod", "gpt-4o") {
		t.Fatal("team-a: keyed gateway, gpt-4o only")
	}
	if b, _ := m.Consumer(KeyHash("sk-elchi-b")); !b.Allows("any", "any", "any") {
		t.Fatal("no lists: everything")
	}
	if w := strings.Join(m.Warnings(), "\n"); strings.Contains(w, "no enabled consumer") || strings.Contains(w, "cost quota") {
		t.Fatalf("a correct set warns nothing about consumers: %s", w)
	}
}

func TestPricing(t *testing.T) {
	m, err := LoadFiles(consumerFiles(""))
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := m.PriceOf("openai-prod", "gpt-4o"); !ok || p.InputPerMTok != 2 {
		t.Fatalf("the provider-specific price wins: %+v", p)
	}
	if p, ok := m.PriceOf("other", "gpt-4o"); !ok || p.InputPerMTok != 2.5 {
		t.Fatalf("else the model's provider-less price: %+v", p)
	}
	if _, ok := m.PriceOf("openai-prod", "unpriced"); ok {
		t.Fatal("no price for an unpriced model")
	}
	one := 1.0
	p := Price{InputPerMTok: 2, OutputPerMTok: 8, CachedInputPerMTok: &one}
	// 1M input of which 400k cached, 500k output: 600k×2 + 400k×1 + 500k×8 = 5.6
	if got := p.Cost(1_000_000, 500_000, 400_000); math.Abs(got-5.6) > 1e-9 {
		t.Fatalf("cost %v", got)
	}
	if got := (Price{InputPerMTok: 3}).Cost(1_000_000, 0, 1_000_000); math.Abs(got-3) > 1e-9 {
		t.Fatalf("without a cached rate cached input is input: %v", got)
	}
}

func TestConsumerValidation(t *testing.T) {
	bad := func(spec string) error {
		doc := "apiVersion: ai.elchi.io/v1\nkind: AIGatewayConfig\nspec:\n" + spec
		_, err := LoadFiles(append(consumerFiles(""), File{Name: "zz.yaml", Data: []byte(doc)}))
		return err
	}
	for name, tc := range map[string]struct{ spec, want string }{
		"raw key":        {"  consumers:\n    - { name: c1, keys: [sk-elchi-oops] }\n", "a key itself, not its hash"},
		"bad hash":       {"  consumers:\n    - { name: c1, keys: [\"sha256:abc\"] }\n", "is not \"sha256:<64 hex>\""},
		"shared key":     {"  consumers:\n    - { name: c1, keys: [\"" + KeyHash("sk-elchi-a") + "\"] }\n", "also a key of consumer"},
		"dup name":       {"  consumers:\n    - { name: team-a, keys: [] }\n", "consumer \"team-a\" is declared more than once"},
		"bad name":       {"  consumers:\n    - { name: Team_A, keys: [] }\n", "lowercase DNS-label"},
		"unknown gw":     {"  consumers:\n    - { name: c1, keys: [], gateways: [nope] }\n", "unknown gateway \"nope\""},
		"unknown prov":   {"  consumers:\n    - { name: c1, keys: [], providers: [nope] }\n", "unknown provider \"nope\""},
		"negative cost":  {"  consumers:\n    - { name: c1, keys: [], quota: { costPerDay: -1 } }\n", "quota.costPerDay must be a non-negative amount"},
		"dup price":      {"  pricing:\n    - { model: gpt-4o, inputPerMTok: 1, outputPerMTok: 1 }\n", "priced more than once"},
		"price no model": {"  pricing:\n    - { inputPerMTok: 1, outputPerMTok: 1 }\n", "model is required"},
		"price provider": {"  pricing:\n    - { provider: nope, model: m, inputPerMTok: 1, outputPerMTok: 1 }\n", "names unknown provider"},
	} {
		err := bad(tc.spec)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want %q, got %v", name, tc.want, err)
		}
	}
}

func TestConsumerWarnings(t *testing.T) {
	m, err := LoadFiles([]File{{Name: "p.yaml", Data: []byte(validDoc)}, {Name: "k.yaml", Data: []byte(keyedGateway)}})
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(m.Warnings(), "\n"); !strings.Contains(w, `gateway "keyed" requires a key but no enabled consumer`) {
		t.Fatalf("a keyed gateway nobody may use: %s", w)
	}
	extra := "apiVersion: ai.elchi.io/v1\nkind: AIGatewayConfig\nspec:\n  consumers:\n    - { name: c1, keys: [\"" + KeyHash("sk-elchi-c") +
		"\"], gateways: [public], quota: { costPerDay: 1 } }\n"
	m, err = LoadFiles([]File{{Name: "p.yaml", Data: []byte(validDoc)}, {Name: "k.yaml", Data: []byte(keyedGateway)}, {Name: "c.yaml", Data: []byte(extra)}})
	if err != nil {
		t.Fatal(err)
	}
	w := strings.Join(m.Warnings(), "\n")
	for _, want := range []string{`lists gateway "public", which requires no key`, `cost quota but spec.pricing is empty`} {
		if !strings.Contains(w, want) {
			t.Errorf("missing warning %q in\n%s", want, w)
		}
	}
	// priced, but not every model a cost-limited consumer reaches: that model
	// is refused for it; a model entry no gateway serves allows nothing
	extra = "apiVersion: ai.elchi.io/v1\nkind: AIGatewayConfig\nspec:\n  pricing:\n    - { model: other, inputPerMTok: 1, outputPerMTok: 1 }\n" +
		"  consumers:\n    - { name: c2, keys: [\"" + KeyHash("sk-elchi-d") + "\"], models: [gpt-4o, gpt-4*], quota: { costPerDay: 1 } }\n"
	m, err = LoadFiles([]File{{Name: "p.yaml", Data: []byte(validDoc)}, {Name: "k.yaml", Data: []byte(keyedGateway)}, {Name: "c.yaml", Data: []byte(extra)}})
	if err != nil {
		t.Fatal(err)
	}
	w = strings.Join(m.Warnings(), "\n")
	for _, want := range []string{`model "gpt-4o" (provider "openai-prod") of gateway "keyed" has no price: 1 consumer(s) with a cost quota (c2) are refused it (403)`,
		`consumer "c2" lists model "gpt-4*", which no gateway`} {
		if !strings.Contains(w, want) {
			t.Errorf("missing warning %q in\n%s", want, w)
		}
	}
	if strings.Contains(w, `lists model "gpt-4o"`) {
		t.Errorf("a served model warned:\n%s", w)
	}
}

// A set without consumers or prices keeps its version: the new fields are
// absent from the hashed JSON, so an upgrade reloads nothing.
func TestConsumerFieldsKeepVersions(t *testing.T) {
	m, err := LoadFiles([]File{{Name: "p.yaml", Data: []byte(validDoc)}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(m)
	for _, k := range []string{`"consumers"`, `"pricing"`, `"requireKey"`} {
		if strings.Contains(string(b), k) {
			t.Fatalf("%s in the hashed JSON of a set without it: %s", k, b)
		}
	}
}

func TestKeyHash(t *testing.T) {
	h := KeyHash("sk-elchi-x")
	if !keyHashRe.MatchString(h) || h == KeyHash("sk-elchi-y") || h != KeyHash("sk-elchi-x") {
		t.Fatalf("hash %q", h)
	}
}

// A cost quota with no prices refuses every request (the sidecar's model
// phase: 403 model_not_priced); the warning said "its cost stays 0".
func TestWarningCostQuotaWithoutPricingSaysRefused(t *testing.T) {
	m := &Merged{Consumers: []Consumer{{Name: "c", Quota: &Quota{CostPerDay: 5}}}}
	for _, w := range m.consumerWarnings() {
		if strings.Contains(w, "spec.pricing is empty") {
			if !strings.Contains(w, "403 model_not_priced") || strings.Contains(w, "stays 0") {
				t.Fatalf("warning %q", w)
			}
			return
		}
	}
	t.Fatal("no warning for a cost quota without pricing")
}
