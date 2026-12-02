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
  - host syntax (exact names or one leading `*.` label; `"*"` is not a host);
  - a host belongs to exactly one gateway across the whole set;
  - every model's provider exists.

  A gateway with no hosts is valid: it is served only as a listener's default
  gateway. Which gateways a listener serves, and its default, are elchi's
  listener settings, not part of this schema.
- **Model lists:** `Merged.ModelLists(gateway)` gives a gateway's
  `/v1/models` and `/anthropic/v1/models` answers in the extproc's own
  format; elchi has Envoy answer them per gateway.
- **Limits:** CEL cost expressions are compiled in the same environment the
  upstream extproc uses. Integer results must be `uint`, for example
  `output_tokens * 4u`.
- **Request capture:** a gateway that captures full content needs valid age
  X25519 recipients (`spec.capture.recipients`).
- **Consumers** (`spec.consumers`, for gateways with `requireKey: true`):
  - names are unique; keys are `KeyHash(key)` values (`sha256:<hex>`), never
    the `sk-elchi-…` key itself, and a key belongs to one consumer;
  - the gateways and providers a consumer lists exist;
  - quotas: tokens per day/month, requests per minute/day, cost per
    day/month (non-negative).
- **Pricing** (`spec.pricing`): per model per million tokens, optionally per
  provider (that entry wins); one price per provider and model.

`Merged.Warnings()` also names keyed gateways nobody may use, consumers
listing a gateway that requires no key, and cost quotas without prices.

Any error rejects the whole set. Decoding is strict: unknown fields are
errors.

## Development

```
go test ./...
go test -race ./...
golangci-lint run ./...
```

Licensed under the Apache License 2.0.
