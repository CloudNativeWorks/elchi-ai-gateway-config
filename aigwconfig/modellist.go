package aigwconfig

import (
	"encoding/json"
	"time"
)

// ModelCreatedAt is the "created" time every model list reports: a real
// per-model creation time lives nowhere in elchi, and a render-time stamp
// would change the output on every render.
var ModelCreatedAt = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

// Primary is the provider that answers a model first: its first priority-0
// candidate, else its single provider.
func (m Model) Primary() string {
	for _, e := range m.Candidates() {
		if e.Priority == 0 {
			return e.Provider
		}
	}
	return m.Provider
}

// OwnedByOf is what the model lists report as the model's owner: OwnedBy, or
// the type of the provider answering it first.
func (m *Merged) OwnedByOf(md Model) string {
	if md.OwnedBy != "" {
		return md.OwnedBy
	}
	p := md.Primary()
	for _, pr := range m.Providers {
		if pr.Name == p {
			return string(pr.Type)
		}
	}
	return ""
}

type openAIModel struct {
	ID      string `json:"id"`
	Created int64  `json:"created"`
	Object  string `json:"object"`
	OwnedBy string `json:"owned_by"`
}

type openAIModelList struct {
	Data   []openAIModel `json:"data"`
	Object string        `json:"object"`
}

type anthropicModel struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	DisplayName string `json:"display_name"`
	CreatedAt   string `json:"created_at"`
}

type anthropicModelList struct {
	Data    []anthropicModel `json:"data"`
	FirstID string           `json:"first_id,omitempty"`
	HasMore bool             `json:"has_more"`
	LastID  string           `json:"last_id,omitempty"`
}

// ModelLists are a gateway's /v1/models (OpenAI) and /anthropic/v1/models
// (Anthropic) answers, in the upstream extproc's own format (v1.3.0
// internal/extproc/models_processor.go). elchi-backend has Envoy answer
// them per gateway (a direct response on each gateway's virtual host): the
// extproc picks its list by the Host alone, which cannot follow a
// listener's own default gateway.
func (m *Merged) ModelLists(g *Gateway) (openAI, anthropic []byte) {
	o := openAIModelList{Object: "list", Data: make([]openAIModel, 0, len(g.Models))}
	a := anthropicModelList{Data: make([]anthropicModel, 0, len(g.Models))}
	for _, md := range g.Models {
		o.Data = append(o.Data, openAIModel{ID: md.Model, Created: ModelCreatedAt.Unix(), Object: "model", OwnedBy: m.OwnedByOf(md)})
		a.Data = append(a.Data, anthropicModel{ID: md.Model, Type: "model", DisplayName: md.Model, CreatedAt: ModelCreatedAt.UTC().Format(time.RFC3339)})
	}
	if len(a.Data) > 0 {
		a.FirstID, a.LastID = a.Data[0].ID, a.Data[len(a.Data)-1].ID
	}
	openAI, _ = json.Marshal(o)
	anthropic, _ = json.Marshal(a)
	return openAI, anthropic
}
