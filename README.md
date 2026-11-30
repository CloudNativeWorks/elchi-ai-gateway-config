# elchi-ai-gateway-config

The configuration schema of [elchi](https://github.com/CloudNativeWorks)'s
AI gateway: the `AIGatewayConfig` documents (`apiVersion: ai.elchi.io/v1`) an
elchi-ai-gateway sidecar loads from its `conf.d` directory, and the rules
they are validated with.

One package, two users:

- **elchi-ai-gateway** (the edge sidecar) loads `conf.d` with `Load` and
  applies the merged result.
- **elchi-backend** (the control plane) builds the documents from its store,
  writes each file with `MarshalDocument`, and validates the complete file set
  with `LoadFiles` before pushing it. `LoadFiles(set).ShortVersion()` is the
  `config_version` the sidecar reports once that set is applied.

Both sides run the same code, so a set the control plane accepts is a set the
edge accepts.

```go
import "github.com/CloudNativeWorks/elchi-ai-gateway-config/aigwconfig"

raw, _ := aigwconfig.MarshalDocument(aigwconfig.Document{
	APIVersion: aigwconfig.APIVersion,
	Kind:       aigwconfig.Kind,
	Spec:       aigwconfig.Spec{ /* providers, gateways, limits */ },
})
merged, err := aigwconfig.LoadFiles([]aigwconfig.File{{Name: "00-providers.yaml", Data: raw}})
```

## What is validated

- **Providers:** names, types and the credential shape for each type.
- **Gateways:**
  - host syntax (exact names or one leading `*.` label);
  - a host belongs to exactly one gateway across the whole set;
  - at most one default gateway;
  - every model's provider exists.
- **Limits:** CEL cost expressions are compiled in the same environment the
  upstream extproc uses. Integer results must be `uint`, for example
  `output_tokens * 4u`.
- **Request capture:** a gateway that captures full content needs valid age
  X25519 recipients (`spec.capture.recipients`).

Any error rejects the whole set. Decoding is strict: unknown fields are
errors.

## Development

```
go test ./...
go test -race ./...
golangci-lint run ./...
```

Licensed under the Apache License 2.0.
