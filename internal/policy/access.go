// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

// Rule IDs of the access list. A deny rule of the configuration has its own ID
// behind accessRules, so that it cannot look like a rule of the gateway.
const (
	accessRules     = "access."
	ruleUnlisted    = "tools.unlisted"
	ruleInvalidName = "tools.invalid_name"
)

// The client chooses the tool name, so its part of a reason is bounded: the
// bytes of the name, and the bytes after escaping, which can be four times as
// many. The rest of a reason then fits in the 512 bytes that the transport
// keeps, with the rule at its end.
const (
	maxShownTool    = 128
	maxShownEscaped = 256
)

// AccessList is the Evaluator for the access section of gateway.yaml (FR-02). A
// deny rule wins over every allow rule, whatever the order; a tool that no rule
// names gets the default. Deny rules ignore the case of tool names, because an
// MCP server may do so too; allow rules are exact. It is immutable.
type AccessList struct {
	allowByDefault bool
	rules          []config.AccessRule // the tools of deny rules are folded
}

// NewAccessList checks the rules and logs a warning for each setting that
// allows tools nobody listed: the default allow, and an allow rule for "*". A
// nil logger means slog.Default().
func NewAccessList(access config.Access, logger *slog.Logger) (*AccessList, error) {
	if logger == nil {
		logger = slog.Default()
	}
	a := &AccessList{}
	switch access.Default {
	case config.ActionAllow:
		a.allowByDefault = true
	case config.ActionDeny:
	default:
		return nil, fmt.Errorf("policy: the access default must be allow or deny")
	}
	ids := make(map[string]bool, len(access.Rules))
	var open []string
	for i, r := range access.Rules {
		if r.ID == "" || ids[r.ID] {
			return nil, fmt.Errorf("policy: access rule %d has a missing or duplicate id", i)
		}
		ids[r.ID] = true
		if r.Action != config.ActionAllow && r.Action != config.ActionDeny {
			return nil, fmt.Errorf("policy: access rule %q must allow or deny", r.ID)
		}
		for _, patterns := range [][]string{r.Agents, r.Servers, r.Tools} {
			if len(patterns) == 0 || slices.ContainsFunc(patterns, func(p string) bool { return !config.ValidPattern(p) }) {
				return nil, fmt.Errorf("policy: access rule %q has an empty list or an invalid pattern", r.ID)
			}
		}
		if r.Action == config.ActionAllow && slices.Contains(r.Tools, "*") {
			open = append(open, r.ID)
		}
		r.Agents, r.Servers, r.Tools = slices.Clone(r.Agents), slices.Clone(r.Servers), slices.Clone(r.Tools)
		if r.Action == config.ActionDeny {
			for i, p := range r.Tools {
				r.Tools[i] = fold(p)
			}
		}
		a.rules = append(a.rules, r)
	}
	if a.allowByDefault {
		logger.Warn("access.default is allow: every tool that no rule denies can be called")
	}
	for _, id := range open {
		logger.Warn("an access rule allows every tool, also tools that a server adds later", slog.String("rule", id))
	}
	return a, nil
}

// Evaluate implements Evaluator. It never returns an error.
func (a *AccessList) Evaluate(_ context.Context, in Input) (pipeline.Decision, error) {
	if in.List {
		return a.list(in), nil
	}
	if !config.ValidToolName(in.Tool) {
		// No deny rule can name it, but "*" and the default could allow it.
		return pipeline.Deny(ruleInvalidName, "invalid tool name "+shown(in.Tool)+" ("+ruleInvalidName+")"), nil
	}
	allowed := a.allowByDefault
	folded := fold(in.Tool)
	for _, r := range a.rules {
		switch {
		case !applies(r, in):
		case r.Action == config.ActionDeny:
			if matches(r.Tools, folded) {
				return denied(r, "tool "+shown(in.Tool)), nil
			}
		case matches(r.Tools, in.Tool):
			allowed = true
		}
	}
	if !allowed {
		return pipeline.Deny(ruleUnlisted, "no access rule allows tool "+shown(in.Tool)+" for this agent ("+ruleUnlisted+")"), nil
	}
	return pipeline.Allow(), nil
}

// list allows tools/list when the agent may call at least one tool: the default
// or an allow pattern is left that no single deny pattern covers completely.
func (a *AccessList) list(in Input) pipeline.Decision {
	var allow []string
	if a.allowByDefault {
		allow = append(allow, "*")
	}
	var deny []config.AccessRule
	for _, r := range a.rules {
		switch {
		case !applies(r, in):
		case r.Action == config.ActionDeny:
			deny = append(deny, r)
		default:
			allow = append(allow, r.Tools...)
		}
	}
	for _, r := range deny {
		if slices.Contains(r.Tools, "*") {
			return denied(r, "every tool of this server")
		}
	}
	for _, p := range allow {
		p = fold(p)
		covered := slices.ContainsFunc(deny, func(r config.AccessRule) bool {
			return slices.ContainsFunc(r.Tools, func(d string) bool { return covers(d, p) })
		})
		if !covered {
			return pipeline.Allow()
		}
	}
	return pipeline.Deny(ruleUnlisted, "no access rule allows a tool of this server for this agent ("+ruleUnlisted+")")
}

// applies reports whether the rule is about this agent and server.
func applies(r config.AccessRule, in Input) bool {
	return matches(r.Agents, in.Identity.Agent) && matches(r.Servers, in.Server)
}

func matches(patterns []string, name string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return config.MatchName(p, name) })
}

// fold maps names that differ only by case, as strings.EqualFold defines it, to
// the same string. Comparing folded strings is also right for a prefix, where
// variants can differ in length: the Kelvin sign has three bytes, k has one.
func fold(name string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		return least
	}, name)
}

// covers reports whether pattern d matches every name that pattern p matches.
func covers(d, p string) bool {
	if prefix, ok := strings.CutSuffix(p, "*"); ok {
		return strings.HasSuffix(d, "*") && config.MatchName(d, prefix)
	}
	return config.MatchName(d, p)
}

// denied names the rule first: the transport cuts long reasons at the end.
func denied(r config.AccessRule, what string) pipeline.Decision {
	return pipeline.Deny(accessRules+r.ID, "access rule "+strconv.Quote(r.ID)+" denies "+what)
}

// shown quotes a tool name for a message. Everything but printable ASCII is
// escaped, so a name cannot forge log lines or look like another one.
func shown(tool string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(tool); {
		_, size := utf8.DecodeRuneInString(tool[i:])
		escaped := strconv.QuoteToASCII(tool[i : i+size])
		escaped = escaped[1 : len(escaped)-1]
		if i += size; i > maxShownTool || b.Len()+len(escaped) > maxShownEscaped {
			return b.String() + `"...`
		}
		b.WriteString(escaped)
	}
	return b.String() + `"`
}
