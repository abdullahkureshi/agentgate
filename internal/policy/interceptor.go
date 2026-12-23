// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"context"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

const (
	ruleInvalidInput = "policy.invalid_input"
	ruleHiddenTools  = "tools.hidden"
	ruleBadList      = "tools.invalid_list"
)

// Input is what an Evaluator decides on.
type Input struct {
	Identity pipeline.Identity
	Server   string
	// List asks whether the agent may see the tools of Server at all. Tool is
	// then empty.
	List bool
	Tool string
}

// Evaluator decides one call. Implementations must be safe for concurrent use.
// Evaluate returns an error only when it cannot evaluate at all, made with
// pipeline.Unavailable. Every other failure is a deny decision.
type Evaluator interface {
	Evaluate(ctx context.Context, in Input) (pipeline.Decision, error)
}

// Interceptor runs an Evaluator for tools/call and tools/list.
type Interceptor struct{ evaluator Evaluator }

// NewInterceptor returns the stage-3 interceptor. e must not be nil.
func NewInterceptor(e Evaluator) *Interceptor { return &Interceptor{evaluator: e} }

// Name implements pipeline.Interceptor.
func (*Interceptor) Name() string { return "policy" }

// Stage implements pipeline.Interceptor.
func (*Interceptor) Stage() pipeline.Stage { return pipeline.StagePolicy }

// Handle returns the decision of the evaluator. A method that the evaluator
// does not know is denied.
func (i *Interceptor) Handle(ctx context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
	in := Input{Identity: cc.Identity, Server: cc.Server}
	switch cc.Method {
	case mcp.MethodToolsCall:
		in.Tool = cc.Tool
	case mcp.MethodToolsList:
		in.List = true
	default:
		return pipeline.Deny(ruleInvalidInput, "no policy for this method"), nil
	}
	return i.evaluator.Evaluate(ctx, in)
}

// Filter removes the tools from a tools/list result that the agent may not
// call, so that the agent does not plan with them. It is a convenience: every
// call is checked by Interceptor.
type Filter struct{ evaluator Evaluator }

// NewFilter returns the stage-6 interceptor. e must not be nil.
func NewFilter(e Evaluator) *Filter { return &Filter{evaluator: e} }

// Name implements pipeline.Interceptor.
func (*Filter) Name() string { return "policy.filter" }

// Stage implements pipeline.Interceptor.
func (*Filter) Stage() pipeline.Stage { return pipeline.StageScanResult }

// Handle returns a redact decision when it removes a tool. The other tools and
// members stay byte-exact.
func (f *Filter) Handle(ctx context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
	if cc.Method != mcp.MethodToolsList {
		return pipeline.Allow(), nil
	}
	list, err := mcp.DecodeListToolsResult(cc.Result)
	if err != nil {
		return pipeline.Deny(ruleBadList, "the tool list cannot be read"), nil
	}
	tools := list.Tools()
	kept := []byte{'['}
	hidden := false
	for _, t := range tools {
		d, err := f.evaluator.Evaluate(ctx, Input{Identity: cc.Identity, Server: cc.Server, Tool: t.Name()})
		if err != nil {
			return pipeline.Decision{}, err
		}
		switch d.Verdict {
		case pipeline.VerdictAllow, pipeline.VerdictRedact, pipeline.VerdictRequireApproval:
			if len(kept) > 1 {
				kept = append(kept, ',')
			}
			kept = append(kept, t.Raw()...)
		default:
			hidden = true
		}
	}
	if !hidden {
		return pipeline.Allow(), nil
	}
	result, err := list.Object().With("tools", append(kept, ']'))
	if err != nil {
		return pipeline.Deny(ruleBadList, "the tool list cannot be rewritten"), nil
	}
	return pipeline.Redact(result.Raw(), ruleHiddenTools, "tools that this agent may not call were removed"), nil
}
