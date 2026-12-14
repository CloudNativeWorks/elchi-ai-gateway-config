package aigwconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
)

// Consumer is who may use the keyed gateways of the set: an application, a
// team or a person, identified by elchi virtual keys (`sk-elchi-…`, sent as
// `Authorization: Bearer`). Only key hashes are configured; the key itself is
// shown once by the control plane and never stored.
type Consumer struct {
	Name string `yaml:"name" json:"name"`
	// Keys are KeyHash values of the consumer's virtual keys (several, so a
	// key can be rotated without downtime).
	Keys []string `yaml:"keys" json:"keys"`
	// Gateways, Providers and Models narrow what the consumer may use; empty
	// allows all (of the keyed gateways; of their providers and models).
	Gateways  []string `yaml:"gateways" json:"gateways,omitempty"`
	Providers []string `yaml:"providers" json:"providers,omitempty"`
	Models    []string `yaml:"models" json:"models,omitempty"`
	// Quota caps the consumer's use; a request past one gets 429.
	Quota *Quota `yaml:"quota" json:"quota,omitempty"`
	// Disabled refuses every key of the consumer (401) and keeps its usage.
	Disabled bool `yaml:"disabled" json:"disabled,omitempty"`
	// MCP grants MCP servers' tools; none by default.
	MCP []ConsumerMCP `yaml:"mcp" json:"mcp,omitempty"`
}

// Quota is a consumer's limits; zero means no limit. Periods are calendar
// periods in UTC (day, month); requests per minute is a sliding minute.
type Quota struct {
	TokensPerDay      uint64 `yaml:"tokensPerDay" json:"tokensPerDay,omitempty"`
	TokensPerMonth    uint64 `yaml:"tokensPerMonth" json:"tokensPerMonth,omitempty"`
	RequestsPerMinute uint64 `yaml:"requestsPerMinute" json:"requestsPerMinute,omitempty"`
	RequestsPerDay    uint64 `yaml:"requestsPerDay" json:"requestsPerDay,omitempty"`
	// CostPerDay / CostPerMonth are in the price table's currency (USD),
	// computed from token usage × spec.pricing.
	CostPerDay   float64 `yaml:"costPerDay" json:"costPerDay,omitempty"`
	CostPerMonth float64 `yaml:"costPerMonth" json:"costPerMonth,omitempty"`
	// MCPCallsPerMinute / MCPCallsPerDay cap MCP tool calls (tools/call).
	MCPCallsPerMinute uint64 `yaml:"mcpCallsPerMinute" json:"mcpCallsPerMinute,omitempty"`
	MCPCallsPerDay    uint64 `yaml:"mcpCallsPerDay" json:"mcpCallsPerDay,omitempty"`
}

// Bounds of the numbers a set may hold: counts a JavaScript number carries
// exactly (the UI edits them), and amounts whose costs stay finite.
const (
	MaxCount  = 1<<53 - 1
	MaxAmount = 1e12 // a cost quota, in the price table's currency
	MaxPrice  = 1e6  // per million tokens
)

// HasCost reports whether the quota limits spending.
func (q *Quota) HasCost() bool { return q != nil && (q.CostPerDay > 0 || q.CostPerMonth > 0) }

// Price is what a model costs per million tokens. Provider is optional: a
// price for the model on any provider, overridden by a provider-specific one.
type Price struct {
	Provider      string  `yaml:"provider" json:"provider,omitempty"`
	Model         string  `yaml:"model" json:"model"`
	InputPerMTok  float64 `yaml:"inputPerMTok" json:"inputPerMTok"`
	OutputPerMTok float64 `yaml:"outputPerMTok" json:"outputPerMTok"`
	// CachedInputPerMTok is the rate of input tokens read from the provider's
	// cache: unset (nil) is the input rate, 0 is free (a provider that does
	// not charge them).
	CachedInputPerMTok *float64 `yaml:"cachedInputPerMTok,omitempty" json:"cachedInputPerMTok,omitempty"`
}

// CachedRate is the rate cached input tokens cost: the cached rate when one
// is set (0 = free), else the input rate.
func (p Price) CachedRate() float64 {
	if p.CachedInputPerMTok != nil {
		return *p.CachedInputPerMTok
	}
	return p.InputPerMTok
}

// Cost is the price of the given token counts. Cached input tokens are
// part of the input count; they are charged at the cached rate when one is
// set.
func (p Price) Cost(input, output, cachedInput uint64) float64 {
	cached := min(cachedInput, input)
	return (float64(input-cached)*p.InputPerMTok + float64(cached)*p.CachedRate() + float64(output)*p.OutputPerMTok) / 1e6
}

// KeyPrefix starts every elchi virtual key.
const KeyPrefix = "sk-elchi-"

// KeyHash is the configured form of a virtual key: "sha256:<hex>".
func KeyHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "sha256:" + hex.EncodeToString(sum[:])
}

var keyHashRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func (c *Consumer) validate() error {
	var errs []error
	if c.Name == "" {
		errs = append(errs, errors.New("name is required"))
	} else if !nameRe.MatchString(c.Name) {
		errs = append(errs, fmt.Errorf("name %q must be a lowercase DNS-label (a-z, 0-9, '-')", c.Name))
	}
	seen := make(map[string]bool, len(c.Keys))
	for i, k := range c.Keys {
		switch {
		case strings.HasPrefix(k, KeyPrefix):
			errs = append(errs, fmt.Errorf("keys[%d]: a key itself, not its hash: configure KeyHash(key) (\"sha256:<hex>\")", i))
		case !keyHashRe.MatchString(k):
			errs = append(errs, fmt.Errorf("keys[%d]: %q is not \"sha256:<64 hex>\"", i, k))
		case seen[k]:
			errs = append(errs, fmt.Errorf("keys[%d]: listed more than once", i))
		}
		seen[k] = true
	}
	errs = append(errs, validateConsumerMCP(c.MCP)...)
	if q := c.Quota; q != nil {
		for name, v := range map[string]float64{"costPerDay": q.CostPerDay, "costPerMonth": q.CostPerMonth} {
			if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
				errs = append(errs, fmt.Errorf("quota.%s must be a non-negative amount", name))
			} else if v > MaxAmount {
				errs = append(errs, fmt.Errorf("quota.%s must be at most %g", name, MaxAmount))
			}
		}
		for name, v := range map[string]uint64{"tokensPerDay": q.TokensPerDay, "tokensPerMonth": q.TokensPerMonth,
			"requestsPerMinute": q.RequestsPerMinute, "requestsPerDay": q.RequestsPerDay,
			"mcpCallsPerMinute": q.MCPCallsPerMinute, "mcpCallsPerDay": q.MCPCallsPerDay} {
			if v > MaxCount {
				errs = append(errs, fmt.Errorf("quota.%s must be at most %d (what a browser carries exactly)", name, MaxCount))
			}
		}
	}
	return errors.Join(errs...)
}

func (p *Price) validate() error {
	var errs []error
	if p.Model == "" {
		errs = append(errs, errors.New("model is required"))
	}
	rates := map[string]float64{"inputPerMTok": p.InputPerMTok, "outputPerMTok": p.OutputPerMTok}
	if p.CachedInputPerMTok != nil {
		rates["cachedInputPerMTok"] = *p.CachedInputPerMTok
	}
	for name, v := range rates {
		if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			errs = append(errs, fmt.Errorf("%s must be a non-negative amount", name))
		} else if v > MaxPrice {
			errs = append(errs, fmt.Errorf("%s must be at most %g per million tokens", name, MaxPrice))
		}
	}
	return errors.Join(errs...)
}

// validateConsumers checks the merged consumers and prices against the
// set: unique names, a key in one consumer only, references to declared
// gateways and providers, one price per provider and model.
func (m *Merged) validateConsumers(providers, gateways map[string]bool) error {
	var errs []error
	names := make(map[string]bool, len(m.Consumers))
	keyOwner := make(map[string]string)
	for _, c := range m.Consumers {
		if c.Name != "" {
			if names[c.Name] {
				errs = append(errs, fmt.Errorf("consumer %q is declared more than once", c.Name))
			}
			names[c.Name] = true
		}
		for _, k := range c.Keys {
			if prev, ok := keyOwner[k]; ok && prev != c.Name {
				errs = append(errs, fmt.Errorf("a key of consumer %q is also a key of consumer %q", c.Name, prev))
			}
			keyOwner[k] = c.Name
		}
		for _, g := range c.Gateways {
			if !gateways[g] {
				errs = append(errs, fmt.Errorf("consumer %q: unknown gateway %q", c.Name, g))
			}
		}
		for _, p := range c.Providers {
			if !providers[p] {
				errs = append(errs, fmt.Errorf("consumer %q: unknown provider %q", c.Name, p))
			}
		}
	}
	prices := make(map[[2]string]bool, len(m.Pricing))
	for _, p := range m.Pricing {
		if p.Provider != "" && !providers[p.Provider] {
			errs = append(errs, fmt.Errorf("pricing: model %q names unknown provider %q", p.Model, p.Provider))
		}
		k := [2]string{p.Provider, p.Model}
		if prices[k] {
			errs = append(errs, fmt.Errorf("pricing: model %q (provider %q) is priced more than once", p.Model, p.Provider))
		}
		prices[k] = true
	}
	return errors.Join(errs...)
}

// consumerWarnings lists consumer settings that are accepted but likely wrong.
func (m *Merged) consumerWarnings() []string {
	var out []string
	// an unpriced model refused to consumers with a cost quota: one warning
	// per model, not per consumer (thousands of consumers × models were
	// millions of lines, logged on every reload)
	type unpriced struct{ gateway, model, provider, asked string }
	refused := map[unpriced][]string{}
	priced := map[[2]string]bool{} // PriceOf scans the table: once per provider and model
	var order []unpriced
	grouped := func() {
		for _, k := range order {
			names := refused[k]
			shown := strings.Join(names[:min(3, len(names))], ", ")
			if len(names) > 3 {
				shown += fmt.Sprintf(" and %d more", len(names)-3)
			}
			provider := fmt.Sprintf("provider %q", k.provider)
			if k.asked != k.model {
				provider += fmt.Sprintf(", asked for %q", k.asked)
			}
			out = append(out, fmt.Sprintf("model %q (%s) of gateway %q has no price: %d consumer(s) with a cost quota (%s) are refused it (403)",
				k.model, provider, k.gateway, len(names), shown))
		}
	}
	keyed := make(map[string]bool)
	for _, g := range m.Gateways {
		if g.RequireKey {
			keyed[g.Name] = true
		}
	}
	for _, g := range m.Gateways {
		if !g.RequireKey {
			continue
		}
		if !slices.ContainsFunc(m.Consumers, func(c Consumer) bool {
			return !c.Disabled && len(c.Keys) > 0 && (len(c.Gateways) == 0 || slices.Contains(c.Gateways, g.Name))
		}) {
			out = append(out, fmt.Sprintf("gateway %q requires a key but no enabled consumer with a key may use it: every request gets 401", g.Name))
		}
	}
	for _, c := range m.Consumers {
		for _, g := range c.Gateways {
			if !keyed[g] && slices.ContainsFunc(m.Gateways, func(x Gateway) bool { return x.Name == g }) {
				out = append(out, fmt.Sprintf("consumer %q lists gateway %q, which requires no key: anyone may use it, and its use is not counted for the consumer", c.Name, g))
			}
		}
		if c.Quota.HasCost() && len(m.Pricing) == 0 {
			// not "its cost stays 0": the gateway refuses a cost-quota
			// consumer every model it has no price for (403
			// model_not_priced), here every model
			out = append(out, fmt.Sprintf("consumer %q has a cost quota but spec.pricing is empty: every request it sends is refused (403 model_not_priced) until the models it uses have prices", c.Name))
		}
		served := map[string]bool{}
		for _, g := range m.Gateways {
			if !g.RequireKey || (len(c.Gateways) > 0 && !slices.Contains(c.Gateways, g.Name)) {
				continue
			}
			for _, md := range g.Models {
				served[md.Model] = true
				// a pooled model needs every provider allowed (a retry may
				// go to any): one the consumer may not use refuses it
				if cands := md.Candidates(); len(c.Providers) > 0 && len(cands) > 1 &&
					(len(c.Models) == 0 || slices.Contains(c.Models, md.Model)) {
					var some bool
					var missing []string
					for _, e := range cands {
						if slices.Contains(c.Providers, e.Provider) {
							some = true
						} else if !slices.Contains(missing, e.Provider) {
							missing = append(missing, e.Provider)
						}
					}
					if some {
						for _, p := range missing {
							out = append(out, fmt.Sprintf("consumer %q may not use provider %q of model %q (gateway %q): every provider of the model must be allowed, so the model is refused for it (403 model_not_allowed)", c.Name, p, md.Model, g.Name))
						}
					}
				}
				if !c.Quota.HasCost() || len(m.Pricing) == 0 {
					continue
				}
				// every provider that may serve it, priced under the name
				// it is asked for (what its usage is billed by)
				for _, e := range md.Candidates() {
					if !c.Allows(g.Name, e.Provider, md.Model) {
						continue
					}
					asked := m.ProviderModel(e, md.Model)
					pk := [2]string{e.Provider, asked}
					ok, seen := priced[pk]
					if !seen {
						_, ok = m.PriceOf(e.Provider, asked)
						priced[pk] = ok
					}
					if !ok {
						k := unpriced{g.Name, md.Model, e.Provider, asked}
						if refused[k] == nil {
							order = append(order, k)
						}
						refused[k] = append(refused[k], c.Name)
					}
				}
			}
		}
		for _, model := range c.Models {
			if !served[model] {
				out = append(out, fmt.Sprintf("consumer %q lists model %q, which no gateway requiring a key that it may use serves (names match exactly): the entry allows nothing", c.Name, model))
			}
		}
	}
	grouped()
	return out
}

// Consumer returns the consumer a key hash belongs to.
func (m *Merged) Consumer(keyHash string) (*Consumer, bool) {
	for i := range m.Consumers {
		if slices.Contains(m.Consumers[i].Keys, keyHash) {
			return &m.Consumers[i], true
		}
	}
	return nil, false
}

// PriceOf returns the price of a model on a provider: the provider-specific
// entry, else the model's provider-less one.
func (m *Merged) PriceOf(provider, model string) (Price, bool) {
	var any Price
	found := false
	for _, p := range m.Pricing {
		if p.Model != model {
			continue
		}
		if p.Provider == provider {
			return p, true
		}
		if p.Provider == "" {
			any, found = p, true
		}
	}
	return any, found
}

// Allows reports whether the consumer may use the model of the gateway,
// served by the provider.
func (c *Consumer) Allows(gateway, provider, model string) bool {
	return (len(c.Gateways) == 0 || slices.Contains(c.Gateways, gateway)) &&
		(len(c.Providers) == 0 || slices.Contains(c.Providers, provider)) &&
		(len(c.Models) == 0 || slices.Contains(c.Models, model))
}
