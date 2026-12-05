package aigwconfig

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ModelProvider is one provider of a model served by several: the requests
// of a priority level are split by the weights of its providers; a provider
// failing a request (connect failure, 5xx, 429 — the gateway's failover)
// hands it to another provider of its level, then to the next level. A
// level takes requests only while the one above has no healthy provider,
// or on a retry. Model is the model's name at this provider
// (the client's name when empty).
type ModelProvider struct {
	Provider string `yaml:"provider" json:"provider"`
	Model    string `yaml:"model" json:"model,omitempty"`
	// Priority: 0 is the primary level, 1–4 the fallbacks in order.
	Priority int `yaml:"priority" json:"priority,omitempty"`
	// Weight: the share within its priority level (1–100, default 1).
	Weight int `yaml:"weight" json:"weight,omitempty"`
}

// Failover is how a gateway's models with several providers retry: on
// which failures (connect-failure, 5xx, 429), how often, how long an
// attempt may stay silent, and how long a provider failing in a row (5xx,
// gateway errors — not 429) is left out.
type Failover struct {
	RetryOn []string `yaml:"retryOn" json:"retryOn,omitempty"`
	// NumRetries: 0 is one retry per other candidate (at most 5; none for a
	// model of one candidate).
	NumRetries int `yaml:"numRetries" json:"numRetries,omitempty"`
	// PerTryIdleTimeout ends an attempt silent for this long (a Go
	// duration, 1s–10m) — before its first byte, when another provider is
	// tried, and also mid-answer: a streamed answer pausing this long is
	// cut, with no retry once it started. Set it above the longest pause
	// of a model's stream. Empty: the route's idle timeout.
	PerTryIdleTimeout string `yaml:"perTryIdleTimeout" json:"perTryIdleTimeout,omitempty"`
	// Outlier: nil is the default (3 errors in a row, 30s out); an empty
	// one ({}) turns it off.
	Outlier *Outlier `yaml:"outlier" json:"outlier,omitempty"`
}

// Outlier leaves a provider out after ConsecutiveErrors failures in a row
// (5xx or gateway errors), for Ejection (a Go duration).
type Outlier struct {
	ConsecutiveErrors int    `yaml:"consecutiveErrors" json:"consecutiveErrors,omitempty"`
	Ejection          string `yaml:"ejection" json:"ejection,omitempty"`
}

// RetryOn values.
const (
	RetryConnectFailure = "connect-failure"
	Retry5xx            = "5xx"
	Retry429            = "429"
)

var retryOnValues = []string{RetryConnectFailure, Retry5xx, Retry429}

const (
	maxModelProviders = 8
	maxPriority       = 4
	maxWeight         = 100
	maxRetries        = 5
)

// Candidates are the model's providers: its list, or its one provider as
// a list of one (weight 1, priority 0). Weights default to 1.
func (m Model) Candidates() []ModelProvider {
	if len(m.Providers) == 0 {
		if m.Provider == "" {
			return nil
		}
		return []ModelProvider{{Provider: m.Provider, Weight: 1}}
	}
	out := make([]ModelProvider, len(m.Providers))
	for i, p := range m.Providers {
		if p.Weight == 0 {
			p.Weight = 1
		}
		out[i] = p
	}
	return out
}

// Pooled reports whether the model needs a cluster of its own: more than
// one provider, or a provider asked for a model of another name.
func (m Model) Pooled() bool {
	return len(m.Providers) > 1 || (len(m.Providers) == 1 && m.Providers[0].Model != "")
}

// ProviderNames are the distinct providers of the model, in order.
func (m Model) ProviderNames() []string {
	var out []string
	for _, c := range m.Candidates() {
		if !slices.Contains(out, c.Provider) {
			out = append(out, c.Provider)
		}
	}
	return out
}

// backendSep joins a provider and its model in a backend name: provider
// names (nameRe) never contain it.
const backendSep = "~"

// BackendName is the extproc backend serving the entry: the provider's own,
// or one of its own when the entry names its model (the same provider,
// asked for that model). Envoy endpoints carry it as
// per_route_rule_backend_name.
func (p ModelProvider) BackendName() string {
	if p.Model == "" {
		return p.Provider
	}
	return p.Provider + backendSep + p.Model
}

// ProviderOfBackend is the provider of a backend name (BackendName).
func ProviderOfBackend(backend string) string {
	if i := strings.Index(backend, backendSep); i >= 0 {
		return backend[:i]
	}
	return backend
}

// ProviderModel is the name a provider is asked for the model by (what its
// usage and prices are keyed by): the entry's own, else the provider's
// modelNameOverride, else the client's.
func (m *Merged) ProviderModel(e ModelProvider, clientModel string) string {
	if e.Model != "" {
		return e.Model
	}
	for _, p := range m.Providers {
		if p.Name == e.Provider && p.ModelNameOverride != "" {
			return p.ModelNameOverride
		}
	}
	return clientModel
}

// EffectiveFailover is the gateway's failover with the defaults: every
// failure kind, one retry per other candidate, 3 errors → 30s out.
func (g *Gateway) EffectiveFailover() Failover {
	f := Failover{}
	if g.Failover != nil {
		f = *g.Failover
	}
	if len(f.RetryOn) == 0 {
		f.RetryOn = slices.Clone(retryOnValues)
	}
	switch {
	case f.Outlier == nil:
		f.Outlier = &Outlier{ConsecutiveErrors: 3, Ejection: "30s"}
	case f.Outlier.ConsecutiveErrors == 0:
		f.Outlier = nil // turned off
	}
	return f
}

// RetriesFor is the number of retries a request to m gets: the gateway's,
// or one per other candidate.
func (f Failover) RetriesFor(m Model) int {
	if f.NumRetries > 0 {
		return f.NumRetries
	}
	// one candidate: a retry could only go back to it (a provider already
	// rate-limiting would get the request twice)
	return min(len(m.Candidates())-1, maxRetries)
}

// validateProviders checks a model's provider list.
func (m Model) validateProviders() []error {
	var errs []error
	if m.Provider != "" && len(m.Providers) > 0 {
		return []error{errors.New("give provider or providers, not both")}
	}
	if len(m.Providers) > maxModelProviders {
		errs = append(errs, fmt.Errorf("at most %d providers", maxModelProviders))
	}
	seen := map[string]bool{}
	primary := false
	for i, p := range m.Providers {
		if p.Provider == "" {
			errs = append(errs, fmt.Errorf("providers[%d]: provider is required", i))
			continue
		}
		if k := p.BackendName(); seen[k] {
			errs = append(errs, fmt.Errorf("providers[%d]: %s is listed more than once", i, k))
		} else {
			seen[k] = true
		}
		if p.Priority < 0 || p.Priority > maxPriority {
			errs = append(errs, fmt.Errorf("providers[%d] (%s): priority %d: 0 to %d", i, p.Provider, p.Priority, maxPriority))
		}
		if p.Priority == 0 {
			primary = true
		}
		if p.Weight < 0 || p.Weight > maxWeight {
			errs = append(errs, fmt.Errorf("providers[%d] (%s): weight %d: 1 to %d", i, p.Provider, p.Weight, maxWeight))
		}
	}
	if len(m.Providers) > 0 && !primary {
		errs = append(errs, errors.New("one provider at least must be at priority 0 (the primary)"))
	}
	return errs
}

// validate checks a gateway's failover settings.
func (f *Failover) validate() []error {
	var errs []error
	for _, r := range f.RetryOn {
		if !slices.Contains(retryOnValues, r) {
			errs = append(errs, fmt.Errorf("retryOn %q: one of %s", r, strings.Join(retryOnValues, ", ")))
		}
	}
	if f.NumRetries < 0 || f.NumRetries > maxRetries {
		errs = append(errs, fmt.Errorf("numRetries %d: 0 to %d", f.NumRetries, maxRetries))
	}
	if f.PerTryIdleTimeout != "" {
		if err := durationIn(f.PerTryIdleTimeout, time.Second, 10*time.Minute); err != nil {
			errs = append(errs, fmt.Errorf("perTryIdleTimeout: %w", err))
		}
	}
	if o := f.Outlier; o != nil && o.ConsecutiveErrors != 0 {
		if o.ConsecutiveErrors < 1 || o.ConsecutiveErrors > 100 {
			errs = append(errs, fmt.Errorf("outlier.consecutiveErrors %d: 1 to 100 (0 turns it off)", o.ConsecutiveErrors))
		}
		if o.Ejection == "" {
			errs = append(errs, errors.New("outlier.ejection is required (e.g. 30s)"))
		} else if err := durationIn(o.Ejection, time.Second, time.Hour); err != nil {
			errs = append(errs, fmt.Errorf("outlier.ejection: %w", err))
		}
	}
	return errs
}

func durationIn(s string, lo, hi time.Duration) error {
	d, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("%q is not a duration (e.g. 30s, 2m)", s)
	}
	if d < lo || d > hi {
		return fmt.Errorf("%s: %s to %s", s, lo, shortDuration(hi))
	}
	return nil
}

// shortDuration writes a whole hour or minute as 1h / 10m.
func shortDuration(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.String()
}

// mixedAPIWarnings: a model whose providers include a native anthropic one
// (Messages API only) and OpenAI-format ones fails on half the requests:
// a retry to the other kind cannot translate them.
func (m *Merged) mixedAPIWarnings() []string {
	typ := map[string]ProviderType{}
	for _, p := range m.Providers {
		typ[p.Name] = p.Type
	}
	var out []string
	for _, g := range m.Gateways {
		for _, md := range g.Models {
			native, other := false, false
			for _, p := range md.ProviderNames() {
				if typ[p] == ProviderAnthropic {
					native = true
				} else {
					other = true
				}
			}
			if native && other {
				// the Messages API reaches OpenAI-format providers too (the
				// engine translates); only an OpenAI-format request that
				// lands on the native provider fails
				out = append(out, fmt.Sprintf("model %q of gateway %q mixes a native anthropic provider with OpenAI-format providers: an OpenAI-format request (/v1/chat/completions) that lands on the native anthropic provider fails (422 unsupported API schema); use aws-anthropic or gcp-anthropic for Claude here", md.Model, g.Name))
			}
		}
	}
	return out
}
