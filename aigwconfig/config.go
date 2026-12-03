// Package aigwconfig is elchi-ai-gateway's configuration schema
// (apiVersion ai.elchi.io/v1, kind AIGatewayConfig): the documents in the
// gateway's hot-reloaded conf.d directory, how they load, merge and validate,
// and how they are written. elchi-ai-gateway applies them on the edge;
// elchi-backend builds, validates and pushes them with the same code, so a
// set the control plane accepts is a set the edge accepts.
//
// The schema is deliberately elchi's own, NOT the upstream extproc's filterapi
// format: filterapi lives under the upstream's internal/ tree with no
// compatibility guarantee and carries a version gate that only the edge can
// stamp correctly. The gateway renders this schema into the pinned filterapi
// shape.
package aigwconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
)

// Envelope constants every document must carry. Versioning the envelope lets a
// future v2 schema coexist in the same directory during a migration.
const (
	APIVersion = "ai.elchi.io/v1"
	Kind       = "AIGatewayConfig"
)

// ProviderType enumerates the supported LLM provider flavors. Each maps 1:1 to
// an upstream filterapi APISchemaName (the gateway renders it).
type ProviderType string

const (
	ProviderOpenAI       ProviderType = "openai"
	ProviderAnthropic    ProviderType = "anthropic"
	ProviderAzureOpenAI  ProviderType = "azure-openai"
	ProviderAWSBedrock   ProviderType = "aws-bedrock"
	ProviderAWSAnthropic ProviderType = "aws-anthropic"
	// ProviderAWSOpenAI is AWS's OpenAI-compatible endpoint (SigV4 auth).
	ProviderAWSOpenAI    ProviderType = "aws-openai"
	ProviderGCPVertexAI  ProviderType = "gcp-vertexai"
	ProviderGCPAnthropic ProviderType = "gcp-anthropic"
	ProviderCohere       ProviderType = "cohere"
	// ProviderTypeSafe is TypeSafe's SystemOne API: served only on the
	// extproc's /typesafe/v1/systemone endpoint (no streaming).
	ProviderTypeSafe ProviderType = "typesafe"
)

// LimitType enumerates the request-cost calculation kinds, passed through to
// filterapi llmRequestCosts (which feed Envoy rate-limit metadata).
type LimitType string

const (
	LimitInputToken              LimitType = "InputToken"
	LimitOutputToken             LimitType = "OutputToken"
	LimitTotalToken              LimitType = "TotalToken"
	LimitCachedInputToken        LimitType = "CachedInputToken"
	LimitCacheCreationInputToken LimitType = "CacheCreationInputToken"
	LimitReasoningToken          LimitType = "ReasoningToken"
	LimitCEL                     LimitType = "CEL"
)

// Document is one AIGatewayConfig YAML document as found in a conf.d file.
// Multiple documents (across files or --- separated in one file) are merged by
// Load; uniqueness constraints apply to the merged set — the same model as
// elchi-shield's SecurityPolicy files.
type Document struct {
	APIVersion string   `yaml:"apiVersion" json:"apiVersion"`
	Kind       string   `yaml:"kind" json:"kind"`
	Metadata   Metadata `yaml:"metadata" json:"metadata,omitzero"`
	Spec       Spec     `yaml:"spec" json:"spec"`
}

// Spec is the body of one document. Every part merges across documents:
// providers are shared by all gateways, gateways are selected per request by
// host, and spec-level limits apply to every gateway.
type Spec struct {
	// Providers are the shared LLM backends (credentials live here, once).
	Providers []Provider `yaml:"providers" json:"providers,omitempty"`
	// Gateways are the host-selected logical gateways served on this VM.
	Gateways []Gateway `yaml:"gateways" json:"gateways,omitempty"`
	// Limits apply to every gateway (filterapi globalLLMRequestCosts).
	Limits []Limit `yaml:"limits" json:"limits,omitempty"`
	// Capture carries set-wide request-log settings (the content encryption
	// recipients); per-gateway levels live on Gateway.Capture.
	Capture *CaptureSpec `yaml:"capture" json:"capture,omitempty"`
	// Consumers may use the gateways that require a key (Gateway.RequireKey).
	Consumers []Consumer `yaml:"consumers" json:"consumers,omitempty"`
	// Pricing prices models per million tokens, for cost quotas and usage.
	Pricing []Price `yaml:"pricing" json:"pricing,omitempty"`
	// Sensitive is the project's sensitive-data policy (one file sets it).
	Sensitive *SensitivePolicy `yaml:"sensitive" json:"sensitive,omitempty"`
	// MCPServers are the MCP servers the gateways may serve (Gateway.MCP).
	MCPServers []MCPServer `yaml:"mcpServers" json:"mcpServers,omitempty"`
	// MCP is the set-wide MCP setting (one file sets it).
	MCP *MCPSpec `yaml:"mcp" json:"mcp,omitempty"`
}

// CaptureSpec is the set-wide part of request capture.
type CaptureSpec struct {
	// Recipients are age X25519 public keys ("age1…") of the project. Full
	// content is encrypted to ALL of them on the VM; only the holder of a
	// matching private key (the elchi backend) can read it. Several allow
	// key rotation. Required as soon as any gateway captures "full".
	Recipients []string `yaml:"recipients" json:"recipients,omitempty"`
}

// CaptureLevel is how much of each request the request log keeps.
type CaptureLevel string

const (
	// CaptureOff keeps nothing for the gateway.
	CaptureOff CaptureLevel = "off"
	// CaptureMetadata keeps a per-request row without any message content
	// (who/what/tokens/latency/status). The default.
	CaptureMetadata CaptureLevel = "metadata"
	// CaptureFull also keeps the prompt/completion content — redacted,
	// truncated and encrypted on the VM.
	CaptureFull CaptureLevel = "full"
)

// GatewayCapture configures the request log for one gateway. Every field is
// optional; EffectiveCapture fills the defaults.
type GatewayCapture struct {
	Level CaptureLevel `yaml:"level" json:"level,omitempty"`
	// SampleRate (0..1) is the share of requests whose CONTENT is kept at
	// level full; metadata rows are always kept. Default 1.
	SampleRate *float64 `yaml:"sampleRate" json:"sampleRate,omitempty"`
	// MaxContentBytes truncates each content field. Default 65536.
	MaxContentBytes int `yaml:"maxContentBytes" json:"maxContentBytes,omitempty"`
	// RetentionDays is the per-row TTL in the request log. Default 7.
	RetentionDays int `yaml:"retentionDays" json:"retentionDays,omitempty"`
	// Redact configures PII/secret masking of content (level full).
	Redact *RedactSpec `yaml:"redact" json:"redact,omitempty"`
}

// RedactSpec selects the built-in detectors and extra regex patterns. A nil
// Builtin means "all detectors"; an explicit empty list disables them.
type RedactSpec struct {
	Builtin  []string `yaml:"builtin" json:"builtin"`
	Patterns []string `yaml:"patterns" json:"patterns,omitempty"`
}

// Built-in redaction detector names (implemented by the gateway's request log).
var BuiltinRedactors = []string{"email", "phone", "credit_card", "iban", "tckn", "secrets"}

// CapturePolicy is a gateway's effective request-log policy (defaults
// applied).
type CapturePolicy struct {
	Level           CaptureLevel
	SampleRate      float64
	MaxContentBytes int
	RetentionDays   int
	Builtin         []string
	Patterns        []string
}

// Capture defaults.
const (
	DefaultCaptureLevel    = CaptureMetadata
	DefaultMaxContentBytes = 64 * 1024
	DefaultRetentionDays   = 7
)

// EffectiveCapture resolves the gateway's capture policy with defaults.
func (g *Gateway) EffectiveCapture() CapturePolicy {
	p := CapturePolicy{
		Level: DefaultCaptureLevel, SampleRate: 1,
		MaxContentBytes: DefaultMaxContentBytes, RetentionDays: DefaultRetentionDays,
		Builtin: BuiltinRedactors,
	}
	c := g.Capture
	if c == nil {
		return p
	}
	if c.Level != "" {
		p.Level = c.Level
	}
	if c.SampleRate != nil {
		p.SampleRate = *c.SampleRate
	}
	if c.MaxContentBytes > 0 {
		p.MaxContentBytes = c.MaxContentBytes
	}
	if c.RetentionDays > 0 {
		p.RetentionDays = c.RetentionDays
	}
	if c.Redact != nil {
		if c.Redact.Builtin != nil {
			p.Builtin = c.Redact.Builtin
		}
		p.Patterns = c.Redact.Patterns
	}
	return p
}

// Gateway is one logical LLM gateway: the models it exposes (each pinned to
// a shared provider), the hosts that select it, and its own limits.
//
// Name is a cross-system contract: the Envoy routes generated for this
// gateway carry it as route metadata aigateway.envoy.io/aigw_route_name, which
// is how the extproc scopes per-gateway limits.
type Gateway struct {
	Name string `yaml:"name" json:"name"`
	// Hosts select this gateway: exact names or a single leading wildcard
	// ("*.example.com"), each claimed by one gateway only. A host reaches the
	// gateway only on the listeners it is bound to; a listener may also name
	// one of its gateways its default, serving hosts no gateway of that
	// listener claims. Empty: reachable only as some listener's default.
	Hosts  []string `yaml:"hosts" json:"hosts,omitempty"`
	Models []Model  `yaml:"models" json:"models"`
	// Limits apply only to this gateway (filterapi llmRequestCosts with
	// routeName = Name). A key shared with a spec-level limit overrides it.
	Limits []Limit `yaml:"limits" json:"limits,omitempty"`
	// Capture configures the request log for this gateway (default:
	// metadata rows, no content).
	Capture *GatewayCapture `yaml:"capture" json:"capture,omitempty"`
	// RequireKey admits only consumers' virtual keys (401 otherwise) and
	// applies their model allowlists and quotas.
	RequireKey bool `yaml:"requireKey" json:"requireKey,omitempty"`
	// Sensitive overrides the project's sensitive-data policy for this
	// gateway, type by type.
	Sensitive *SensitivePolicy `yaml:"sensitive" json:"sensitive,omitempty"`
	// Failover: how its models with several providers retry (defaults:
	// EffectiveFailover).
	Failover *Failover `yaml:"failover" json:"failover,omitempty"`
	// MCP serves MCP servers' tools on the gateway (at MCPPath); requires a
	// key: consumers are granted tools one by one (Consumer.MCP).
	MCP *GatewayMCP `yaml:"mcp" json:"mcp,omitempty"`
}

// Metadata labels a document for logs/configz; it has no runtime effect.
type Metadata struct {
	Name string `yaml:"name" json:"name"`
}

// Provider describes one upstream LLM backend. Name is a cross-system
// contract: the Envoy provider cluster's endpoint metadata
// aigateway.envoy.io/per_route_rule_backend_name must carry the same string,
// or the extproc rejects requests with "unknown backend".
type Provider struct {
	Name string       `yaml:"name" json:"name"`
	Type ProviderType `yaml:"type" json:"type"`
	// APIVersion is the provider API version (filterapi schema.version).
	// Required for azure-openai (e.g. "2024-12-01-preview"); optional elsewhere.
	APIVersion string `yaml:"apiVersion" json:"apiVersion,omitempty"`
	// PathPrefix is the provider API path prefix (filterapi schema.prefix),
	// meaningful for OpenAI/Anthropic style APIs (e.g. "v1").
	PathPrefix string `yaml:"pathPrefix" json:"pathPrefix,omitempty"`
	// ModelNameOverride rewrites the requested model name before it is sent
	// upstream (e.g. route "gpt-4o" to a fine-tuned deployment name).
	ModelNameOverride string      `yaml:"modelNameOverride" json:"modelNameOverride,omitempty"`
	Credentials       Credentials `yaml:"credentials" json:"credentials"`
	// Headers optionally mutates request headers toward this provider.
	Headers *HeaderMutation `yaml:"headers" json:"headers,omitempty"`
	// CredentialOverride lets a client bring its own key for this provider
	// (header x-elchi-provider-key; Envoy moves it into dynamic metadata and
	// removes the header). Without one the configured credential is used.
	CredentialOverride *CredentialOverride `yaml:"credentialOverride" json:"credentialOverride,omitempty"`
	// Body mutates the translated request body toward this provider.
	Body *BodyMutation `yaml:"body" json:"body,omitempty"`
	// AnthropicBeta filters the anthropic-beta header values sent to an
	// aws-anthropic or gcp-anthropic provider.
	AnthropicBeta *AnthropicBetaFilter `yaml:"anthropicBeta" json:"anthropicBeta,omitempty"`
}

// CredentialOverride turns a client's own provider key on for a provider.
type CredentialOverride struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
}

// BodyMutation sets and removes top-level or nested (dot-path) JSON fields of
// the request body the extproc sends upstream; removes run first. A set
// value is a JSON value: a string is written quoted ("flex").
type BodyMutation struct {
	Set    []BodyField `yaml:"set" json:"set,omitempty"`
	Remove []string    `yaml:"remove" json:"remove,omitempty"`
}

// BodyField is one body field to set.
type BodyField struct {
	Path  string `yaml:"path" json:"path"`
	Value string `yaml:"value" json:"value"`
}

// AnthropicBetaMode is how AnthropicBetaFilter.Values is read.
type AnthropicBetaMode string

const (
	AnthropicBetaAllow AnthropicBetaMode = "allow"
	AnthropicBetaDeny  AnthropicBetaMode = "deny"
)

// AnthropicBetaFilter keeps (allow) or drops (deny) the listed
// anthropic-beta values; exact, case-sensitive match.
type AnthropicBetaFilter struct {
	Mode   AnthropicBetaMode `yaml:"mode" json:"mode"`
	Values []string          `yaml:"values" json:"values"`
}

// Credentials holds exactly one variant matching the provider type
// (validated). Values are inline literals — the same model the upstream
// filterapi uses — so files carrying them must live with 0600 permissions.
// All log output goes through LogValue and is redacted.
type Credentials struct {
	// APIKey is the key literal for openai, anthropic, azure-openai and cohere.
	// For aws-* and gcp-* types a credentials block is still required (region
	// / project), but the secret inside it is optional: without it the
	// extproc uses the VM's identity (AWS default chain incl. instance role;
	// GCP Application Default Credentials, auto-refreshed).
	APIKey string `yaml:"apiKey" json:"apiKey,omitempty"`
	// AWS credentials for aws-bedrock / aws-anthropic.
	AWS *AWSCredentials `yaml:"aws" json:"aws,omitempty"`
	// GCP credentials for gcp-vertexai / gcp-anthropic.
	GCP *GCPCredentials `yaml:"gcp" json:"gcp,omitempty"`
	// AzureEntra is the Microsoft Entra ID identity of an azure-openai
	// provider, instead of apiKey: the gateway gets and refreshes the token.
	AzureEntra *AzureEntraCredentials `yaml:"azureEntra" json:"azureEntra,omitempty"`
}

// AzureEntraCredentials is an Entra ID application (tenantId, clientId,
// clientSecret) or the VM's managed identity (managedIdentity; clientId names
// a user-assigned one).
type AzureEntraCredentials struct {
	TenantID        string `yaml:"tenantId" json:"tenantId,omitempty"`
	ClientID        string `yaml:"clientId" json:"clientId,omitempty"`
	ClientSecret    string `yaml:"clientSecret" json:"clientSecret,omitempty"`
	ManagedIdentity bool   `yaml:"managedIdentity" json:"managedIdentity,omitempty"`
}

// AWSCredentials mirrors filterapi AWSAuth: the literal contents of an AWS
// shared-credentials file plus the region.
type AWSCredentials struct {
	// CredentialFile is the literal file content, e.g.
	// "[default]\naws_access_key_id = ...\naws_secret_access_key = ...".
	// Empty = the AWS SDK default chain (instance role, env, IRSA…).
	CredentialFile string `yaml:"credentialFile" json:"credentialFile,omitempty"`
	Region         string `yaml:"region" json:"region"`
}

// GCPCredentials mirrors filterapi GCPAuth.
type GCPCredentials struct {
	AccessToken string `yaml:"accessToken" json:"accessToken"`
	Region      string `yaml:"region" json:"region"`
	ProjectName string `yaml:"projectName" json:"projectName"`
}

// HeaderMutation optionally sets/removes request headers toward a provider.
type HeaderMutation struct {
	Set    []Header `yaml:"set" json:"set,omitempty"`
	Remove []string `yaml:"remove" json:"remove,omitempty"`
}

// Header is one header name/value pair. Values may carry secrets, so LogValue
// redacts them.
type Header struct {
	Name  string `yaml:"name" json:"name"`
	Value string `yaml:"value" json:"value"`
}

// Model declares one model a gateway serves and which shared provider
// handles it. It feeds the /v1/models listing and validation; the actual
// model→cluster dispatch happens in Envoy via the x-ai-eg-model header the
// extproc sets.
type Model struct {
	Model    string `yaml:"model" json:"model"`
	Provider string `yaml:"provider" json:"provider,omitempty"`
	// Providers serve the model together instead of one Provider: weighted
	// within a priority level, the next level on failure (Failover).
	Providers []ModelProvider `yaml:"providers" json:"providers,omitempty"`
	// OwnedBy is reported in /v1/models; defaults to the provider type.
	OwnedBy string `yaml:"ownedBy" json:"ownedBy,omitempty"`
}

// Limit configures one llmRequestCost entry: the extproc writes the computed
// cost under MetadataKey in Envoy dynamic metadata (namespace
// io.envoy.ai_gateway) for rate-limit/quota use.
type Limit struct {
	MetadataKey string    `yaml:"metadataKey" json:"metadataKey"`
	Type        LimitType `yaml:"type" json:"type"`
	// CEL is the cost expression, required iff Type is CEL. It is passed
	// through verbatim; the extproc compiles it.
	CEL string `yaml:"cel" json:"cel,omitempty"`
}

// Merged is the effective configuration: every document in conf.d combined.
// It is what render consumes and what the content hash covers.
type Merged struct {
	Providers []Provider `json:"providers"`
	Gateways  []Gateway  `json:"gateways"`
	Limits    []Limit    `json:"limits"`
	// Recipients is the de-duplicated union of spec.capture.recipients.
	Recipients []string `json:"recipients,omitempty"`
	// Consumers and Pricing are the union of every document's (omitted from
	// the hash when empty, so a set without them keeps its version).
	Consumers []Consumer `json:"consumers,omitempty"`
	Pricing   []Price    `json:"pricing,omitempty"`
	// Sensitive is spec.sensitive (omitted from the hash when unset).
	Sensitive *SensitivePolicy `json:"sensitive,omitempty"`
	// MCPServers and MCPSessionSeed are spec.mcpServers and
	// spec.mcp.sessionSeed (omitted from the hash when unset).
	MCPServers     []MCPServer `json:"mcpServers,omitempty"`
	MCPSessionSeed string      `json:"mcpSessionSeed,omitempty"`
	// Sources are the file paths that contributed, in load order. Excluded
	// from the hash so identical content in renamed files stays Unchanged.
	Sources []string `json:"-"`
	// looseFiles are sources readable beyond their owner (see Warnings).
	looseFiles []string
	// sensitiveFiles are the sources that set spec.sensitive (one may).
	sensitiveFiles []string
	// mcpFiles are the sources that set spec.mcp (one may).
	mcpFiles []string
}

// Hash returns the full content hash of the merged config.
func (m *Merged) Hash() string {
	b, err := json.Marshal(m)
	if err != nil {
		// Marshal of plain structs cannot fail; keep a defensive fallback.
		return "error"
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ShortVersion is the 12-hex prefix of Hash, used as the human-facing config
// version in /configz and logs (same convention as elchi-shield).
func (m *Merged) ShortVersion() string {
	return m.Hash()[:12]
}

// GatewaySummary is the credential-free view of one gateway (for configz).
type GatewaySummary struct {
	Name    string       `json:"name"`
	Hosts   []string     `json:"hosts,omitempty"`
	Models  []string     `json:"models"`
	Limits  []string     `json:"limits,omitempty"`
	Capture CaptureLevel `json:"capture"`
	// MCP names the MCP servers the gateway serves.
	MCP []string `json:"mcp,omitempty"`
}

// Warnings lists accepted-but-risky settings (logged by the supervisor and
// printed by `validate`).
func (m *Merged) Warnings() []string {
	var out []string
	out = append(out, m.consumerWarnings()...)
	out = append(out, m.sensitiveWarnings()...)
	out = append(out, m.mixedAPIWarnings()...)
	out = append(out, m.mcpWarnings()...)
	for _, f := range m.looseFiles {
		out = append(out, f+" is readable beyond its owner; conf.d files carry provider credentials and Envoy's user is in the elchi group — chmod 0600")
	}
	for _, p := range m.Providers {
		if p.Type == ProviderAnthropic {
			out = append(out, fmt.Sprintf("provider %q (anthropic) serves only the native Anthropic Messages API (/anthropic/v1/messages, or /v1/messages with --endpoint-prefixes anthropic:/); OpenAI-format chat clients reach Claude through aws-anthropic or gcp-anthropic providers", p.Name))
		}
		if p.Type == ProviderTypeSafe {
			out = append(out, fmt.Sprintf("provider %q (typesafe) serves only the TypeSafe SystemOne API at /typesafe/v1/systemone, without streaming", p.Name))
		}
		if p.Credentials.GCP != nil && p.Credentials.GCP.AccessToken != "" {
			out = append(out, fmt.Sprintf("provider %q: a static GCP access token expires (typically within 1h) and is never refreshed; omit accessToken to use the VM's auto-refreshed Application Default Credentials", p.Name))
		}
	}
	return out
}

// Summaries lists every gateway in load order with its models and limit keys.
func (m *Merged) Summaries() []GatewaySummary {
	out := make([]GatewaySummary, 0, len(m.Gateways))
	for _, g := range m.Gateways {
		s := GatewaySummary{Name: g.Name, Hosts: append([]string(nil), g.Hosts...),
			Models: make([]string, 0, len(g.Models)), Capture: g.EffectiveCapture().Level}
		for _, md := range g.Models {
			s.Models = append(s.Models, md.Model)
		}
		for _, l := range g.Limits {
			s.Limits = append(s.Limits, l.MetadataKey)
		}
		if g.MCP != nil {
			s.MCP = append([]string(nil), g.MCP.Servers...)
		}
		out = append(out, s)
	}
	return out
}

// LogValue redacts every secret-bearing field.
func (c Credentials) LogValue() slog.Value {
	attrs := make([]slog.Attr, 0, 4)
	if c.APIKey != "" {
		attrs = append(attrs, slog.String("apiKey", "[REDACTED]"))
	}
	if c.AWS != nil {
		attrs = append(attrs, slog.String("aws", "[REDACTED region="+c.AWS.Region+"]"))
	}
	if c.GCP != nil {
		attrs = append(attrs, slog.String("gcp", fmt.Sprintf("[REDACTED region=%s project=%s]", c.GCP.Region, c.GCP.ProjectName)))
	}
	if e := c.AzureEntra; e != nil {
		if e.ManagedIdentity {
			attrs = append(attrs, slog.String("azureEntra", "managedIdentity clientId="+e.ClientID))
		} else {
			attrs = append(attrs, slog.String("azureEntra", fmt.Sprintf("[REDACTED tenant=%s client=%s]", e.TenantID, e.ClientID)))
		}
	}
	return slog.GroupValue(attrs...)
}

// LogValue redacts header values (they may carry tokens).
func (h Header) LogValue() slog.Value {
	return slog.GroupValue(slog.String("name", h.Name), slog.String("value", "[REDACTED]"))
}
