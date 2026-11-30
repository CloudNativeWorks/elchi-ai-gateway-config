package aigwconfig

import (
	"fmt"
	"sync"

	"github.com/google/cel-go/cel"
)

// The upstream extproc compiles every CEL limit when it builds its runtime
// config and REJECTS the whole config on a bad one (filterapi/runtime.go →
// llmcostcel.NewProgram). Validating with the exact same environment here
// turns that runtime rejection (or, at startup, a crash loop) into a pre-flight
// error the courier sees before it commits the push.
//
// Mirror of upstream internal/llmcostcel (v1.3.0): same variable names and
// types, same sanity evaluation with dummy values, same integer-result rule.

var (
	celEnvOnce sync.Once
	celEnv     *cel.Env
	errCELEnv  error
)

func costCELEnv() (*cel.Env, error) {
	celEnvOnce.Do(func() {
		celEnv, errCELEnv = cel.NewEnv(
			cel.Variable("model", cel.StringType),
			cel.Variable("backend", cel.StringType),
			cel.Variable("route_name", cel.StringType),
			cel.Variable("input_tokens", cel.UintType),
			cel.Variable("cached_input_tokens", cel.UintType),
			cel.Variable("cache_creation_input_tokens", cel.UintType),
			cel.Variable("output_tokens", cel.UintType),
			cel.Variable("total_tokens", cel.UintType),
			cel.Variable("reasoning_tokens", cel.UintType),
		)
	})
	return celEnv, errCELEnv
}

// checkCostCEL compiles expr and evaluates it once with dummy values, exactly
// like the upstream does before accepting a config.
func checkCostCEL(expr string) error {
	env, err := costCELEnv()
	if err != nil {
		return fmt.Errorf("CEL environment: %w", err)
	}
	ast, issues := env.Compile(expr)
	if issues != nil && issues.Err() != nil {
		return fmt.Errorf("cannot compile CEL expression: %w", issues.Err())
	}
	prog, err := env.Program(ast)
	if err != nil {
		return fmt.Errorf("cannot create CEL program: %w", err)
	}
	out, _, err := prog.Eval(map[string]any{
		"model": "dummy", "backend": "dummy", "route_name": "dummy",
		"input_tokens": uint32(0), "cached_input_tokens": uint32(0),
		"cache_creation_input_tokens": uint32(0), "output_tokens": uint32(0),
		"total_tokens": uint32(0), "reasoning_tokens": uint32(0),
	})
	if err != nil || out == nil {
		return fmt.Errorf("failed to evaluate CEL expression: %w", err)
	}
	switch out.Type() {
	case cel.IntType:
		if v, _ := out.Value().(int64); v < 0 {
			return fmt.Errorf("CEL expression result is negative (%d)", v)
		}
	case cel.UintType:
	default:
		return fmt.Errorf("CEL expression result is not an integer, got %v", out.Type())
	}
	return nil
}
