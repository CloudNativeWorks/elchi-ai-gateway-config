package aigwconfig

import (
	"encoding/json"

	"sigs.k8s.io/yaml"
)

// MarshalDocument renders d as a conf.d YAML document — the form elchi-backend
// writes. It goes through the JSON tags, which omit unset optional fields and
// keep the nil-versus-empty distinction of redact.builtin (nil = every
// built-in detector, [] = none). LoadFiles parses the result back to the same
// configuration (guarded by a round-trip test), so a document built in code
// and one written by hand are interchangeable.
func MarshalDocument(d Document) ([]byte, error) {
	j, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	return yaml.JSONToYAML(j)
}
