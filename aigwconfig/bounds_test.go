package aigwconfig

import (
	"strings"
	"testing"
)

// Values a browser cannot carry or that overflow a cost are refused: a JS
// number loses integers past 2^53 (the UI's unchanged save of 2^64-1 came
// back 400), and a price of 1e305/MTok made a cost +Inf, which the usage
// API cannot encode (review 3).
func TestValueBounds(t *testing.T) {
	bad := map[string]string{
		"token quota past 2^53":       "  consumers:\n    - { name: c, quota: { tokensPerDay: 9007199254740993 } }\n",
		"request quota at uint64 max": "  consumers:\n    - { name: c, quota: { requestsPerDay: 18446744073709551615 } }\n",
		"huge cost quota":             "  consumers:\n    - { name: c, quota: { costPerMonth: 1e300 } }\n",
		"huge price":                  "  pricing:\n    - { model: m, inputPerMTok: 1e305, outputPerMTok: 1 }\n",
	}
	for name, spec := range bad {
		err := bad1(spec)
		if err == nil || !strings.Contains(err.Error(), "at most") {
			t.Errorf("%s: %v", name, err)
		}
	}
	ok := "  consumers:\n    - { name: c, quota: { tokensPerDay: 9007199254740991, costPerMonth: 1000000 } }\n  pricing:\n    - { model: m, inputPerMTok: 150, outputPerMTok: 600 }\n"
	if err := bad1(ok); err != nil {
		t.Fatalf("the largest values a UI can carry: %v", err)
	}
}

func bad1(extra string) error {
	doc := "apiVersion: ai.elchi.io/v1\nkind: AIGatewayConfig\nspec:\n" + extra
	_, err := LoadFiles([]File{{Name: "p.yaml", Data: []byte(validDoc)}, {Name: "x.yaml", Data: []byte(doc)}})
	return err
}

// The "every request gets 401" warning: a keyed gateway whose only
// consumer is disabled, or has no key, still warns (review 3 found the
// condition unguarded by any test).
func TestKeyedGatewayNobodyCanUseWarns(t *testing.T) {
	for name, consumer := range map[string]string{
		"disabled": `{ name: c, keys: ["` + KeyHash("sk-elchi-x") + `"], disabled: true }`,
		"no key":   `{ name: c }`,
	} {
		doc := "apiVersion: ai.elchi.io/v1\nkind: AIGatewayConfig\nspec:\n  consumers:\n    - " + consumer + "\n"
		m, err := LoadFiles([]File{{Name: "p.yaml", Data: []byte(validDoc)}, {Name: "k.yaml", Data: []byte(keyedGateway)}, {Name: "c.yaml", Data: []byte(doc)}})
		if err != nil {
			t.Fatal(err)
		}
		if w := strings.Join(m.Warnings(), "\n"); !strings.Contains(w, `gateway "keyed" requires a key but no enabled consumer`) {
			t.Errorf("%s: no warning in\n%s", name, w)
		}
	}
}

// Several gateways without hosts load: each is served only as some
// listener's default gateway, which elchi-backend validates per listener
// (2026-12-02: the default gateway is a listener's choice).
func TestSeveralHostlessGatewaysLoad(t *testing.T) {
	doc := "apiVersion: ai.elchi.io/v1\nkind: AIGatewayConfig\nspec:\n  gateways:\n" +
		"    - { name: wild, hosts: [\"*.example.com\"], models: [{ model: a, provider: openai-prod }] }\n" +
		"    - { name: inside, models: [{ model: b, provider: openai-prod }] }\n" +
		"    - { name: outside, models: [{ model: c, provider: openai-prod }] }\n"
	m, err := LoadFiles([]File{{Name: "p.yaml", Data: []byte(validDoc)}, {Name: "g.yaml", Data: []byte(doc)}})
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(m.Warnings(), "\n"); strings.Contains(w, "default gateway") {
		t.Fatalf("a default-gateway warning is left:\n%s", w)
	}
}
