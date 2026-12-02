package aigwconfig

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// The provider-level features of the upstream extproc v1.3.0 the schema
// opens (2026-12-02): the TypeSafe provider, Azure Entra ID (client secret,
// managed identity), a client's own provider key (credentialOverride), body
// mutation and the anthropic-beta filter. Each rule mirrors what the
// upstream controller enforces before it writes the extproc config — the
// extproc itself enforces none of it.

func loadSpec(t *testing.T, spec string) (*Merged, error) {
	t.Helper()
	return LoadFiles([]File{{Name: "00.yaml", Data: []byte("apiVersion: ai.elchi.io/v1\nkind: AIGatewayConfig\nspec:\n" + spec)}})
}

func mustFail(t *testing.T, what, spec, want string) {
	t.Helper()
	_, err := loadSpec(t, spec)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: %v, want an error naming %q", what, err, want)
	}
}

func mustLoad(t *testing.T, what, spec string) *Merged {
	t.Helper()
	m, err := loadSpec(t, spec)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	return m
}

func TestTypeSafeProvider(t *testing.T) {
	m := mustLoad(t, "typesafe", `  providers:
    - {name: ts, type: typesafe, credentials: {apiKey: k}}
`)
	if w := strings.Join(m.Warnings(), "\n"); !strings.Contains(w, "/typesafe/v1/systemone") {
		t.Fatalf("no warning about its one endpoint:\n%s", w)
	}
	mustFail(t, "no key", `  providers:
    - {name: ts, type: typesafe, credentials: {}}
`, "credentials.apiKey")
}

func TestAzureEntraCredentials(t *testing.T) {
	mustLoad(t, "client secret", `  providers:
    - {name: az, type: azure-openai, apiVersion: "2024-10-21", credentials: {azureEntra: {tenantId: t1, clientId: c1, clientSecret: s1}}}
`)
	mustLoad(t, "system-assigned managed identity", `  providers:
    - {name: az, type: azure-openai, apiVersion: "2024-10-21", credentials: {azureEntra: {managedIdentity: true}}}
`)
	mustLoad(t, "user-assigned managed identity", `  providers:
    - {name: az, type: azure-openai, apiVersion: "2024-10-21", credentials: {azureEntra: {managedIdentity: true, clientId: c1}}}
`)
	for what, c := range map[string]struct{ creds, want string }{
		"key and Entra":                {`{apiKey: k, azureEntra: {managedIdentity: true}}`, "only one of"},
		"client secret without tenant": {`{azureEntra: {clientId: c1, clientSecret: s1}}`, "tenantId"},
		"client secret without client": {`{azureEntra: {tenantId: t1, clientSecret: s1}}`, "clientId"},
		"neither secret nor identity":  {`{azureEntra: {tenantId: t1, clientId: c1}}`, "clientSecret"},
		"managed identity with secret": {`{azureEntra: {managedIdentity: true, clientSecret: s1}}`, "managedIdentity"},
		"managed identity with tenant": {`{azureEntra: {managedIdentity: true, tenantId: t1}}`, "managedIdentity"},
	} {
		mustFail(t, what, `  providers:
    - {name: az, type: azure-openai, apiVersion: "2024-10-21", credentials: `+c.creds+`}
`, c.want)
	}
	mustFail(t, "Entra on openai", `  providers:
    - {name: o, type: openai, credentials: {apiKey: k, azureEntra: {managedIdentity: true}}}
`, "azureEntra")
	// the secret never reaches a log line
	c := Credentials{AzureEntra: &AzureEntraCredentials{TenantID: "t1", ClientID: "c1", ClientSecret: "very-secret"}}
	if s := fmt.Sprint(slog.GroupValue(c.LogValue().Group()...)); strings.Contains(s, "very-secret") {
		t.Fatalf("log value carries the secret: %s", s)
	}
}

func TestCredentialOverride(t *testing.T) {
	for _, typ := range []string{
		`{name: p, type: openai, credentialOverride: {enabled: true}, credentials: {apiKey: k}}`,
		`{name: p, type: anthropic, credentialOverride: {enabled: true}, credentials: {apiKey: k}}`,
		`{name: p, type: azure-openai, apiVersion: "2024-10-21", credentialOverride: {enabled: true}, credentials: {apiKey: k}}`,
		`{name: p, type: azure-openai, apiVersion: "2024-10-21", credentialOverride: {enabled: true}, credentials: {azureEntra: {managedIdentity: true}}}`,
		`{name: p, type: gcp-vertexai, credentialOverride: {enabled: true}, credentials: {gcp: {accessToken: t, region: r, projectName: p}}}`,
	} {
		mustLoad(t, typ, "  providers:\n    - "+typ+"\n")
	}
	mustFail(t, "aws", `  providers:
    - {name: p, type: aws-bedrock, credentialOverride: {enabled: true}, credentials: {aws: {region: eu-west-1}}}
`, "credentialOverride")
	mustFail(t, "gcp ADC (no configured credential to fall back to)", `  providers:
    - {name: p, type: gcp-vertexai, credentialOverride: {enabled: true}, credentials: {gcp: {region: r, projectName: p}}}
`, "credentialOverride")
	// a pooled model's retry could take one provider's key to another
	mustFail(t, "pooled", `  providers:
    - {name: a, type: openai, credentialOverride: {enabled: true}, credentials: {apiKey: k}}
    - {name: b, type: openai, credentials: {apiKey: k}}
  gateways:
    - name: gw
      hosts: [llm.example.com]
      models:
        - model: chat
          providers: [{provider: a}, {provider: b, priority: 1}]
`, "credentialOverride")
	mustLoad(t, "one provider", `  providers:
    - {name: a, type: openai, credentialOverride: {enabled: true}, credentials: {apiKey: k}}
  gateways:
    - name: gw
      hosts: [llm.example.com]
      models: [{model: chat, provider: a}]
`)
}

func TestBodyMutation(t *testing.T) {
	ok := `  providers:
    - name: p
      type: openai
      credentials: {apiKey: k}
      body:
        set: [{path: max_tokens, value: "512"}, {path: service_tier, value: '"flex"'}, {path: metadata.team, value: '{"a":1}'}]
        remove: [user]
`
	mustLoad(t, "valid", ok)
	mustFail(t, "no path", `  providers:
    - {name: p, type: openai, credentials: {apiKey: k}, body: {set: [{path: "", value: "1"}]}}
`, "path")
	// the extproc writes a JSON-looking value raw: 1.2.3 would make the body invalid
	mustFail(t, "not JSON", `  providers:
    - {name: p, type: openai, credentials: {apiKey: k}, body: {set: [{path: x, value: "1.2.3"}]}}
`, "JSON")
	mustFail(t, "bare word", `  providers:
    - {name: p, type: openai, credentials: {apiKey: k}, body: {set: [{path: x, value: "flex"}]}}
`, "JSON")
	mustFail(t, "empty remove", `  providers:
    - {name: p, type: openai, credentials: {apiKey: k}, body: {remove: [""]}}
`, "remove")
	var sets []string
	for i := range 17 {
		sets = append(sets, fmt.Sprintf(`{path: f%d, value: "1"}`, i))
	}
	mustFail(t, "17 sets", `  providers:
    - {name: p, type: openai, credentials: {apiKey: k}, body: {set: [`+strings.Join(sets, ", ")+`]}}
`, "16")
}

func TestAnthropicBetaFilter(t *testing.T) {
	mustLoad(t, "aws allow", `  providers:
    - {name: p, type: aws-anthropic, anthropicBeta: {mode: allow, values: [prompt-caching-2024-07-31]}, credentials: {aws: {region: eu-west-1}}}
`)
	mustLoad(t, "gcp deny", `  providers:
    - {name: p, type: gcp-anthropic, anthropicBeta: {mode: deny, values: [computer-use-2024-10-22]}, credentials: {gcp: {region: r, projectName: p}}}
`)
	mustFail(t, "openai", `  providers:
    - {name: p, type: openai, anthropicBeta: {mode: deny, values: [x]}, credentials: {apiKey: k}}
`, "anthropicBeta")
	mustFail(t, "native anthropic (the header goes through as sent)", `  providers:
    - {name: p, type: anthropic, anthropicBeta: {mode: deny, values: [x]}, credentials: {apiKey: k}}
`, "anthropicBeta")
	mustFail(t, "no mode", `  providers:
    - {name: p, type: aws-anthropic, anthropicBeta: {values: [x]}, credentials: {aws: {region: eu-west-1}}}
`, "mode")
	// an empty list turns the upstream filter off: never what was meant
	mustFail(t, "empty list", `  providers:
    - {name: p, type: aws-anthropic, anthropicBeta: {mode: allow, values: []}, credentials: {aws: {region: eu-west-1}}}
`, "values")
	mustFail(t, "empty value", `  providers:
    - {name: p, type: aws-anthropic, anthropicBeta: {mode: allow, values: [""]}, credentials: {aws: {region: eu-west-1}}}
`, "values")
}
