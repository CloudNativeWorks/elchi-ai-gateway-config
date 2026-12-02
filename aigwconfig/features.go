package aigwconfig

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Limits the upstream controller enforces on the same fields (CRD
// validation, api/v1beta1 of envoyproxy/ai-gateway v1.3.0); the extproc
// enforces none of them.
const (
	maxBodyFields         = 16
	maxAnthropicBetaValue = 64
)

// CredentialOverrideHeader is the request header a client sends its own
// provider key in. Envoy moves it into dynamic metadata
// (CredentialOverrideNamespace / CredentialOverrideKey) and removes it before
// any other filter sees the request.
const (
	CredentialOverrideHeader    = "x-elchi-provider-key"
	CredentialOverrideNamespace = "io.elchi.aigw.credential"
	CredentialOverrideKey       = "provider_key"
)

// ByoKey reports whether a client may bring its own key for the provider.
func (p Provider) ByoKey() bool {
	return p.CredentialOverride != nil && p.CredentialOverride.Enabled
}

func (e *AzureEntraCredentials) validate() error {
	var errs []error
	if e.ManagedIdentity {
		if e.TenantID != "" || e.ClientSecret != "" {
			errs = append(errs, errors.New("managedIdentity takes only clientId (a user-assigned identity); tenantId and clientSecret belong to an application"))
		}
		return errors.Join(errs...)
	}
	if e.TenantID == "" {
		errs = append(errs, errors.New("tenantId is required"))
	}
	if e.ClientID == "" {
		errs = append(errs, errors.New("clientId is required"))
	}
	if e.ClientSecret == "" {
		errs = append(errs, errors.New("clientSecret is required (or managedIdentity: true)"))
	}
	return errors.Join(errs...)
}

func (p Provider) validateFeatures() []error {
	var errs []error
	if p.ByoKey() {
		switch {
		case credentialKind(p.Type) == "aws":
			errs = append(errs, fmt.Errorf("credentialOverride: not for type %q (an AWS credential is three values)", p.Type))
		case credentialKind(p.Type) == "gcp" && (p.Credentials.GCP == nil || p.Credentials.GCP.AccessToken == ""):
			errs = append(errs, errors.New("credentialOverride: a gcp provider needs credentials.gcp.accessToken to fall back to when a client brings no key"))
		}
	}
	if b := p.Body; b != nil {
		if len(b.Set) > maxBodyFields {
			errs = append(errs, fmt.Errorf("body.set: at most %d fields", maxBodyFields))
		}
		if len(b.Remove) > maxBodyFields {
			errs = append(errs, fmt.Errorf("body.remove: at most %d fields", maxBodyFields))
		}
		for i, f := range b.Set {
			if f.Path == "" {
				errs = append(errs, fmt.Errorf("body.set[%d]: path is required", i))
			}
			// the extproc writes a value that looks like JSON raw and
			// only logs a failure: an invalid one would go out unmutated
			if !json.Valid([]byte(f.Value)) {
				errs = append(errs, fmt.Errorf("body.set[%d] (%s): value must be a JSON value (a string is written quoted: \"flex\")", i, f.Path))
			}
		}
		for i, r := range b.Remove {
			if r == "" {
				errs = append(errs, fmt.Errorf("body.remove[%d]: path is required", i))
			}
		}
	}
	if f := p.AnthropicBeta; f != nil {
		if p.Type != ProviderAWSAnthropic && p.Type != ProviderGCPAnthropic {
			errs = append(errs, fmt.Errorf("anthropicBeta: only for types %q and %q", ProviderAWSAnthropic, ProviderGCPAnthropic))
		}
		if f.Mode != AnthropicBetaAllow && f.Mode != AnthropicBetaDeny {
			errs = append(errs, fmt.Errorf("anthropicBeta.mode %q: allow or deny", f.Mode))
		}
		// an empty list turns the upstream filter off
		if len(f.Values) == 0 || len(f.Values) > maxAnthropicBetaValue {
			errs = append(errs, fmt.Errorf("anthropicBeta.values: 1 to %d values", maxAnthropicBetaValue))
		}
		for i, v := range f.Values {
			if v == "" {
				errs = append(errs, fmt.Errorf("anthropicBeta.values[%d]: empty", i))
			}
		}
	}
	return errs
}
