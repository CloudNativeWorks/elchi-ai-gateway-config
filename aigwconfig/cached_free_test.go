package aigwconfig

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A free cached-input price could not be said: 0 meant "the input rate", so
// a provider that does not charge cached tokens had them charged in full in
// cost quotas and on the Usage page. Unset is the input rate; 0 is free.
func TestACachedInputPriceOfZeroIsFree(t *testing.T) {
	zero := 0.0
	free := Price{Model: "m", InputPerMTok: 3, CachedInputPerMTok: &zero}
	if got := free.Cost(1_000_000, 0, 1_000_000); got != 0 {
		t.Fatalf("free cached input cost %v", got)
	}
	if got := (Price{Model: "m", InputPerMTok: 3}).Cost(1_000_000, 0, 1_000_000); math.Abs(got-3) > 1e-9 {
		t.Fatalf("unset is the input rate: %v", got)
	}
	if free.CachedRate() != 0 || (Price{InputPerMTok: 3}).CachedRate() != 3 {
		t.Fatal("CachedRate")
	}
	// a stored 0 survives JSON (the control plane's store) and YAML (conf.d)
	var j Price
	if err := json.Unmarshal([]byte(`{"model":"m","inputPerMTok":3,"cachedInputPerMTok":0}`), &j); err != nil || j.CachedInputPerMTok == nil || *j.CachedInputPerMTok != 0 {
		t.Fatalf("json: %+v %v", j, err)
	}
	if b, _ := json.Marshal(j); !strings.Contains(string(b), `"cachedInputPerMTok":0`) {
		t.Fatalf("json out: %s", b)
	}
	if b, _ := json.Marshal(Price{Model: "m", InputPerMTok: 3}); strings.Contains(string(b), "cachedInputPerMTok") {
		t.Fatalf("unset is left out: %s", b)
	}
	var y Price
	if err := yaml.Unmarshal([]byte("model: m\ninputPerMTok: 3\ncachedInputPerMTok: 0\n"), &y); err != nil || y.CachedInputPerMTok == nil || *y.CachedInputPerMTok != 0 {
		t.Fatalf("yaml: %+v %v", y, err)
	}
	neg := -1.0
	bad := Price{Model: "m", CachedInputPerMTok: &neg}
	if err := bad.validate(); err == nil {
		t.Fatal("a negative cached price passed")
	}
}
