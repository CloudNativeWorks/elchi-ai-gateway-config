package aigwconfig

import "testing"

// Live test (2026-12-02): a gateway overriding only how the log treats a
// type (the UI's "In the log: Mask", "In requests: Project") sent
// {logMask: true}; the type's rule replaced the project's whole, its action
// went empty and the type stopped being flagged on that gateway. A
// gateway's rule overrides field by field: what it leaves unset is the
// project's.
func TestEffectiveSensitiveOverridesFieldByField(t *testing.T) {
	no, yes := false, true
	m := &Merged{Sensitive: &SensitivePolicy{Types: map[string]SensitiveRule{
		"email": {Action: SensitiveFlag, LogMask: &no},
		"phone": {Action: SensitiveBlock, MinCount: 2, MinLikelihood: "likely"},
		"iban":  {Action: SensitiveFlag},
	}}}
	g := &Gateway{Name: "lab", Sensitive: &SensitivePolicy{Types: map[string]SensitiveRule{
		"email": {LogMask: &yes},          // the log only
		"phone": {MinCount: 3},            // the count only
		"iban":  {Action: SensitiveOff},   // the action only
		"jwt":   {Action: SensitiveBlock}, // a type the project leaves out
	}}}
	p := m.EffectiveSensitive(g)
	if r := p.Types["email"]; r.Action != SensitiveFlag || r.LogMask == nil || !*r.LogMask {
		t.Errorf("email: %+v, want the project's flag and the gateway's mask", r)
	}
	if r := p.Types["phone"]; r.Action != SensitiveBlock || r.MinCount != 3 || r.MinLikelihood != "likely" {
		t.Errorf("phone: %+v", r)
	}
	if r := p.Types["iban"]; r.Action != SensitiveOff {
		t.Errorf("iban: %+v", r)
	}
	if r := p.Types["jwt"]; r.Action != SensitiveBlock {
		t.Errorf("jwt: %+v", r)
	}
	// the project's own policy is untouched
	if r := m.Sensitive.Types["email"]; *r.LogMask || r.Action != SensitiveFlag {
		t.Errorf("project changed: %+v", r)
	}
}
