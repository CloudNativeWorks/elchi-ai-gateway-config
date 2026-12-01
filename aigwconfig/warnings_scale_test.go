package aigwconfig

import (
	"fmt"
	"strconv"
	"testing"
	"time"
)

// Regression (review 3: 100k-2M warnings before): Warnings() (run by `elchi-ai-gateway validate`, which the client courier
// runs on every push, and on every applied reload) at project scale.
func TestWarningsScale(t *testing.T) {
	for _, tc := range []struct{ cons, gws, models, prices int }{{500, 10, 20, 200}, {2000, 20, 50, 1000}} {
		m := &Merged{Providers: []Provider{{Name: "openai", Type: ProviderOpenAI}}}
		for g := 0; g < tc.gws; g++ {
			gw := Gateway{Name: fmt.Sprintf("gw-%d", g), RequireKey: true}
			for i := 0; i < tc.models; i++ {
				gw.Models = append(gw.Models, Model{Model: fmt.Sprintf("model-%d-%d", g, i), Provider: "openai"})
			}
			m.Gateways = append(m.Gateways, gw)
		}
		for p := 0; p < tc.prices; p++ {
			m.Pricing = append(m.Pricing, Price{Model: fmt.Sprintf("priced-%d", p), InputPerMTok: 1})
		}
		for c := 0; c < tc.cons; c++ {
			m.Consumers = append(m.Consumers, Consumer{Name: fmt.Sprintf("c-%d", c), Keys: []string{KeyHash(strconv.Itoa(c))}, Quota: &Quota{CostPerMonth: 10}})
		}
		start := time.Now()
		w := m.Warnings()
		took := time.Since(start)
		t.Logf("%+v: Warnings() %v, %d warnings", tc, took, len(w))
		// one line per unpriced model (or per consumer) is what an operator can read
		if bound := tc.gws*tc.models + tc.cons; len(w) > bound {
			t.Errorf("%+v: %d warnings (> %d), each logged at Warn on every applied reload (cmd/elchi-ai-gateway/main.go:332)", tc, len(w), bound)
		}
	}
}
