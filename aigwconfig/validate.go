package aigwconfig

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"filippo.io/age"
)

// nameRe constrains provider and gateway names to DNS-label-ish strings.
// Provider names are embedded verbatim in Envoy endpoint metadata, gateway
// names in Envoy route metadata, and both in metric labels, so they must stay
// free of whitespace/quoting surprises.
var nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// hostLabelRe is one DNS label of a gateway host (lower-case, checked after
// normalization).
var hostLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// credentialKind maps a provider type to the credential variant it requires.
func credentialKind(t ProviderType) string {
	switch t {
	case ProviderOpenAI, ProviderAnthropic, ProviderAzureOpenAI, ProviderCohere, ProviderTypeSafe:
		return "apiKey"
	case ProviderAWSBedrock, ProviderAWSAnthropic, ProviderAWSOpenAI:
		return "aws"
	case ProviderGCPVertexAI, ProviderGCPAnthropic:
		return "gcp"
	default:
		return ""
	}
}

// validLimitTypes is the closed set accepted for Limit.Type.
var validLimitTypes = map[LimitType]bool{
	LimitInputToken:              true,
	LimitOutputToken:             true,
	LimitTotalToken:              true,
	LimitCachedInputToken:        true,
	LimitCacheCreationInputToken: true,
	LimitReasoningToken:          true,
	LimitCEL:                     true,
}

// validate checks one document in isolation: envelope constants and every
// field that does not depend on other documents. Cross-document constraints
// (name/host uniqueness, model→provider references, the single default
// gateway) live on Merged.validate.
func (d *Document) validate() error {
	var errs []error
	if d.APIVersion != APIVersion {
		errs = append(errs, fmt.Errorf("apiVersion must be %q, got %q", APIVersion, d.APIVersion))
	}
	if d.Kind != Kind {
		errs = append(errs, fmt.Errorf("kind must be %q, got %q", Kind, d.Kind))
	}
	for i := range d.Spec.Providers {
		if err := d.Spec.Providers[i].validate(); err != nil {
			errs = append(errs, fmt.Errorf("spec.providers[%d] (%s): %w", i, d.Spec.Providers[i].Name, err))
		}
	}
	for i := range d.Spec.Gateways {
		if err := d.Spec.Gateways[i].validate(); err != nil {
			errs = append(errs, fmt.Errorf("spec.gateways[%d] (%s): %w", i, d.Spec.Gateways[i].Name, err))
		}
	}
	if err := validateLimits(d.Spec.Limits); err != nil {
		errs = append(errs, fmt.Errorf("spec.limits: %w", err))
	}
	for i := range d.Spec.Consumers {
		if err := d.Spec.Consumers[i].validate(); err != nil {
			errs = append(errs, fmt.Errorf("spec.consumers[%d] (%s): %w", i, d.Spec.Consumers[i].Name, err))
		}
	}
	for i := range d.Spec.MCPServers {
		if err := d.Spec.MCPServers[i].validate(); err != nil {
			errs = append(errs, fmt.Errorf("spec.mcpServers[%d] (%s): %w", i, d.Spec.MCPServers[i].Name, err))
		}
	}
	for i := range d.Spec.Pricing {
		if err := d.Spec.Pricing[i].validate(); err != nil {
			errs = append(errs, fmt.Errorf("spec.pricing[%d] (%s): %w", i, d.Spec.Pricing[i].Model, err))
		}
	}
	return errors.Join(errs...)
}

// validate checks one gateway entry: its name, hosts, models and limits.
func (g *Gateway) validate() error {
	var errs []error
	if g.Name == "" {
		errs = append(errs, errors.New("name is required"))
	} else if !nameRe.MatchString(g.Name) {
		errs = append(errs, fmt.Errorf("name %q must be a lowercase DNS-label (a-z, 0-9, '-')", g.Name))
	}

	seenHost := make(map[string]bool, len(g.Hosts))
	for i, h := range g.Hosts {
		n := strings.ToLower(h)
		if err := validateHost(n); err != nil {
			errs = append(errs, fmt.Errorf("hosts[%d] %q: %w", i, h, err))
			continue
		}
		if seenHost[n] {
			errs = append(errs, fmt.Errorf("hosts[%d]: host %q is listed more than once", i, n))
		}
		seenHost[n] = true
	}

	seenModel := make(map[string]bool, len(g.Models))
	for i, m := range g.Models {
		if m.Model == "" {
			errs = append(errs, fmt.Errorf("models[%d]: model is required", i))
		} else {
			if seenModel[m.Model] {
				errs = append(errs, fmt.Errorf("models[%d]: model %q is declared more than once", i, m.Model))
			}
			seenModel[m.Model] = true
		}
		if m.Provider == "" && len(m.Providers) == 0 {
			errs = append(errs, fmt.Errorf("models[%d] (%s): provider is required", i, m.Model))
		}
		for _, e := range m.validateProviders() {
			errs = append(errs, fmt.Errorf("models[%d] (%s): %w", i, m.Model, e))
		}
	}
	if g.MCP != nil {
		errs = append(errs, g.MCP.validate(g.RequireKey)...)
	}
	if g.Failover != nil {
		for _, e := range g.Failover.validate() {
			errs = append(errs, fmt.Errorf("failover: %w", e))
		}
	}

	if err := validateLimits(g.Limits); err != nil {
		errs = append(errs, fmt.Errorf("limits: %w", err))
	}
	if g.Capture != nil {
		if err := g.Capture.validate(); err != nil {
			errs = append(errs, fmt.Errorf("capture: %w", err))
		}
	}
	if g.Sensitive != nil {
		if err := g.Sensitive.validate(); err != nil {
			errs = append(errs, fmt.Errorf("sensitive: %w", err))
		}
	}
	return errors.Join(errs...)
}

// validate checks a gateway's capture settings.
func (c *GatewayCapture) validate() error {
	var errs []error
	switch c.Level {
	case "", CaptureOff, CaptureMetadata, CaptureFull:
	default:
		errs = append(errs, fmt.Errorf("level %q must be one of off, metadata, full", c.Level))
	}
	if c.SampleRate != nil && (*c.SampleRate < 0 || *c.SampleRate > 1) {
		errs = append(errs, fmt.Errorf("sampleRate %v must be within 0..1", *c.SampleRate))
	}
	if c.MaxContentBytes != 0 && (c.MaxContentBytes < 256 || c.MaxContentBytes > 1<<20) {
		errs = append(errs, fmt.Errorf("maxContentBytes %d must be within 256..1048576", c.MaxContentBytes))
	}
	if c.RetentionDays != 0 && (c.RetentionDays < 1 || c.RetentionDays > 365) {
		errs = append(errs, fmt.Errorf("retentionDays %d must be within 1..365", c.RetentionDays))
	}
	if c.Redact != nil {
		for _, b := range c.Redact.Builtin {
			if !slices.Contains(BuiltinRedactors, b) {
				errs = append(errs, fmt.Errorf("redact.builtin %q is not one of %s", b, strings.Join(BuiltinRedactors, ", ")))
			}
		}
		for i, p := range c.Redact.Patterns {
			if _, err := regexp.Compile(p); err != nil {
				errs = append(errs, fmt.Errorf("redact.patterns[%d]: %w", i, err))
			}
		}
	}
	return errors.Join(errs...)
}

// checkAWSCredentialFile sanity-checks a shared-credentials literal: the
// extproc builds its AWS handler from it when it loads the config, so an
// obviously broken one is a rejected config, not a runtime 403.
func checkAWSCredentialFile(f string) error {
	var hasSection, hasKeyID, hasSecret bool
	for _, line := range strings.Split(f, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			hasSection = true
		case strings.HasPrefix(line, "aws_access_key_id"):
			hasKeyID = strings.Contains(line, "=")
		case strings.HasPrefix(line, "aws_secret_access_key"):
			hasSecret = strings.Contains(line, "=")
		}
	}
	if !hasSection || !hasKeyID || !hasSecret {
		return errors.New("must be a shared-credentials file with a [profile] section, aws_access_key_id and aws_secret_access_key (or omit it to use the VM's AWS identity)")
	}
	return nil
}

// validateHost checks one lower-cased gateway host: an exact DNS name or a
// single leading wildcard ("*.example.com"). Ports, userinfo, paths and
// a trailing dot are rejected: the extproc and Envoy both match on the bare
// host, so anything else could never match and is an input error.
func validateHost(h string) error {
	if h == "*" {
		return errors.New(`"*" is not a host: a listener's default gateway serves the hosts its gateways do not claim (leave hosts empty for a gateway served only as a default)`)
	}
	if h == "" {
		return errors.New("must not be empty")
	}
	if strings.ContainsAny(h, ":@/ \t") {
		return errors.New("must be a bare host name (no port, userinfo, path or whitespace)")
	}
	if strings.HasSuffix(h, ".") {
		return errors.New("must not end with a dot")
	}
	name := h
	if strings.HasPrefix(h, "*.") {
		name = h[2:]
	}
	if len(name) > 253 {
		return errors.New("is longer than 253 characters")
	}
	for _, label := range strings.Split(name, ".") {
		if !hostLabelRe.MatchString(label) {
			return fmt.Errorf("label %q is not a valid DNS label (a wildcard is allowed only as a leading \"*.\")", label)
		}
	}
	return nil
}

// validateLimits checks a limit list: required fields, known types, the
// CEL coupling and metadataKey uniqueness within the list.
func validateLimits(limits []Limit) error {
	var errs []error
	seen := make(map[string]bool, len(limits))
	for i, l := range limits {
		if l.MetadataKey == "" {
			errs = append(errs, fmt.Errorf("[%d]: metadataKey is required", i))
		} else {
			if seen[l.MetadataKey] {
				errs = append(errs, fmt.Errorf("[%d]: metadataKey %q is declared more than once", i, l.MetadataKey))
			}
			seen[l.MetadataKey] = true
		}
		if !validLimitTypes[l.Type] {
			errs = append(errs, fmt.Errorf("[%d] (%s): unknown type %q", i, l.MetadataKey, l.Type))
		}
		if (l.Type == LimitCEL) != (l.CEL != "") {
			errs = append(errs, fmt.Errorf("[%d] (%s): cel must be set exactly when type is %q", i, l.MetadataKey, LimitCEL))
		} else if l.CEL != "" {
			if err := checkCostCEL(l.CEL); err != nil {
				errs = append(errs, fmt.Errorf("[%d] (%s): %w", i, l.MetadataKey, err))
			}
		}
	}
	return errors.Join(errs...)
}

// validate checks a single provider entry.
func (p *Provider) validate() error {
	var errs []error
	if p.Name == "" {
		errs = append(errs, errors.New("name is required"))
	} else if !nameRe.MatchString(p.Name) {
		errs = append(errs, fmt.Errorf("name %q must be a lowercase DNS-label (a-z, 0-9, '-')", p.Name))
	}

	kind := credentialKind(p.Type)
	if kind == "" {
		errs = append(errs, fmt.Errorf("unknown type %q", p.Type))
		return errors.Join(errs...)
	}
	if p.Type == ProviderAzureOpenAI && p.APIVersion == "" {
		errs = append(errs, errors.New("apiVersion is required for azure-openai (e.g. \"2024-12-01-preview\")"))
	}

	// Exactly the credential variant matching the type must be present; a
	// mismatched variant is almost certainly a copy-paste error, and shipping
	// it would only surface as a provider-side 401 at request time.
	switch kind {
	case "apiKey":
		switch {
		case p.Type == ProviderAzureOpenAI && p.Credentials.AzureEntra != nil:
			if p.Credentials.APIKey != "" {
				errs = append(errs, errors.New("credentials: only one of apiKey and azureEntra"))
			}
			if err := p.Credentials.AzureEntra.validate(); err != nil {
				errs = append(errs, fmt.Errorf("credentials.azureEntra: %w", err))
			}
		case p.Credentials.APIKey == "":
			if p.Type == ProviderAzureOpenAI {
				errs = append(errs, errors.New("credentials.apiKey or credentials.azureEntra is required for type \"azure-openai\""))
			} else {
				errs = append(errs, fmt.Errorf("credentials.apiKey is required for type %q", p.Type))
			}
		}
		if p.Credentials.AWS != nil || p.Credentials.GCP != nil {
			errs = append(errs, fmt.Errorf("type %q takes only credentials.apiKey", p.Type))
		}
	case "aws":
		if p.Credentials.AWS == nil || p.Credentials.AWS.Region == "" {
			errs = append(errs, fmt.Errorf("credentials.aws.region is required for type %q (credentialFile is optional: without it the VM's AWS identity is used)", p.Type))
		} else if f := p.Credentials.AWS.CredentialFile; f != "" {
			if err := checkAWSCredentialFile(f); err != nil {
				errs = append(errs, fmt.Errorf("credentials.aws.credentialFile: %w", err))
			}
		}
		if p.Credentials.APIKey != "" || p.Credentials.GCP != nil {
			errs = append(errs, fmt.Errorf("type %q takes only credentials.aws", p.Type))
		}
	case "gcp":
		if p.Credentials.GCP == nil || p.Credentials.GCP.Region == "" || p.Credentials.GCP.ProjectName == "" {
			errs = append(errs, fmt.Errorf("credentials.gcp.region and .projectName are required for type %q (accessToken is optional: without it the VM's Application Default Credentials are used)", p.Type))
		}
		if p.Credentials.APIKey != "" || p.Credentials.AWS != nil {
			errs = append(errs, fmt.Errorf("type %q takes only credentials.gcp", p.Type))
		}
	}

	if p.Credentials.AzureEntra != nil && p.Type != ProviderAzureOpenAI {
		errs = append(errs, fmt.Errorf("credentials.azureEntra is only for type %q", ProviderAzureOpenAI))
	}
	errs = append(errs, p.validateFeatures()...)

	if p.Headers != nil {
		for i, h := range p.Headers.Set {
			if h.Name == "" {
				errs = append(errs, fmt.Errorf("headers.set[%d]: name is required", i))
			}
		}
	}
	return errors.Join(errs...)
}

// validate checks the merged whole: provider/gateway name uniqueness, host
// uniqueness across every gateway (a host selects exactly one gateway),
// model→provider references, and spec-level limit
// key uniqueness across documents.
func (m *Merged) validate() error {
	var errs []error

	providers := make(map[string]bool, len(m.Providers))
	byoKey := make(map[string]bool)
	for _, p := range m.Providers {
		if p.Name == "" {
			continue // reported by the per-document pass
		}
		if providers[p.Name] {
			errs = append(errs, fmt.Errorf("provider %q is declared more than once", p.Name))
		}
		providers[p.Name] = true
		if p.CredentialOverride != nil && p.CredentialOverride.Enabled {
			byoKey[p.Name] = true
		}
	}

	gateways := make(map[string]bool, len(m.Gateways))
	hostOwner := make(map[string]string)
	for _, g := range m.Gateways {
		if g.Name != "" {
			if gateways[g.Name] {
				errs = append(errs, fmt.Errorf("gateway %q is declared more than once", g.Name))
			}
			gateways[g.Name] = true
		}
		for _, h := range g.Hosts {
			if prev, ok := hostOwner[h]; ok && prev != g.Name {
				errs = append(errs, fmt.Errorf("host %q is claimed by both gateway %q and gateway %q", h, prev, g.Name))
				continue
			}
			hostOwner[h] = g.Name
		}
		for _, md := range g.Models {
			names := md.ProviderNames()
			for _, p := range names {
				if !providers[p] {
					errs = append(errs, fmt.Errorf("gateway %q: model %q references unknown provider %q", g.Name, md.Model, p))
				}
			}
			// a retry or a weighted pick would take a client's key for one
			// provider to another
			if len(names) > 1 {
				for _, p := range names {
					if byoKey[p] {
						errs = append(errs, fmt.Errorf("gateway %q: model %q is served by several providers, so provider %q cannot take a client's own key (credentialOverride)", g.Name, md.Model, p))
					}
				}
			}
		}
	}
	needRecipients := false
	for i := range m.Gateways {
		if m.Gateways[i].EffectiveCapture().Level == CaptureFull {
			needRecipients = true
		}
	}
	if needRecipients && len(m.Recipients) == 0 {
		errs = append(errs, errors.New("a gateway captures full content but spec.capture.recipients is empty: content is only ever stored encrypted to the project's public key"))
	}
	for _, r := range m.Recipients {
		// X25519 recipients (age1…): what the backend's request-log keys are;
		// age 1.4 deprecates them for post-quantum hybrid keys — a key change
		// of its own, not this dependency update
		if _, err := age.ParseX25519Recipient(r); err != nil { //nolint:staticcheck // see above
			errs = append(errs, fmt.Errorf("spec.capture.recipients: %q is not an age X25519 public key: %w", r, err))
		}
	}
	if len(m.sensitiveFiles) > 1 {
		errs = append(errs, fmt.Errorf("spec.sensitive is set in more than one file (%s): the project has one sensitive-data policy", strings.Join(m.sensitiveFiles, ", ")))
	}
	if m.Sensitive != nil {
		if err := m.Sensitive.validate(); err != nil {
			errs = append(errs, fmt.Errorf("spec.sensitive: %w", err))
		}
	}

	keys := make(map[string]bool, len(m.Limits))
	for _, l := range m.Limits {
		if l.MetadataKey == "" {
			continue
		}
		if keys[l.MetadataKey] {
			errs = append(errs, fmt.Errorf("spec-level limit metadataKey %q is declared more than once", l.MetadataKey))
		}
		keys[l.MetadataKey] = true
	}

	if err := m.validateConsumers(providers, gateways); err != nil {
		errs = append(errs, err)
	}
	if err := m.validateMCP(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
