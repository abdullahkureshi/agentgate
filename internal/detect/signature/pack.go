// SPDX-License-Identifier: Apache-2.0

package signature

import (
	"iter"
	"regexp"
	"slices"
	"sync"
)

// Category is the kind of attack a rule looks for.
type Category string

// Categories.
const (
	InstructionOverride Category = "instruction_override"
	RoleImpersonation   Category = "role_impersonation"
	FakeMarkup          Category = "fake_markup"
	DataExfiltration    Category = "data_exfiltration"
	Secrecy             Category = "secrecy"
	ToolPoisoning       Category = "tool_poisoning"
	HiddenText          Category = "hidden_text"
	CredentialRequest   Category = "credential_request"
	UnsafeCommand       Category = "unsafe_command"
)

var categories = []Category{InstructionOverride, RoleImpersonation, FakeMarkup, DataExfiltration, Secrecy,
	ToolPoisoning, HiddenText, CredentialRequest, UnsafeCommand}

// neverQuotable lists the categories without a quotation discount. A document
// that quotes one of these asks for something, and quoting does not make it
// harmless.
var neverQuotable = map[Category]bool{CredentialRequest: true, DataExfiltration: true, FakeMarkup: true, ToolPoisoning: true}

// Scope is where a text comes from. A rule applies to some scopes only.
type Scope uint8

// Scopes.
const (
	Arguments    Scope = 1 << iota // params of tools/call and tools/list
	Result                         // result of tools/call
	Tools                          // result of tools/list
	Instructions                   // result of initialize and server/discover
)

var scopeNames = map[string]Scope{"arguments": Arguments, "result": Result, "tools": Tools, "instructions": Instructions}

// Rule is one signature.
type Rule struct {
	ID          string
	Category    Category
	Description string
	Atlas       string // technique in MITRE ATLAS, may be empty
	Score       int    // hundredths

	index    int // in Pack.rules
	category int // in categories
	scopes   Scope
	quotable bool
	groups   int // of anchors
	re       *regexp.Regexp
	size     size

	// behind matches one character and then what re matches directly behind it.
	// Only long windows need it.
	behind func() *regexp.Regexp
}

// Pack is a loaded rule pack. It does not change and is safe for concurrent use.
type Pack struct {
	name, version string
	rules         []*Rule // by ID
	byID          map[string]*Rule
	automaton     *automaton
	uses          [][]anchorUse // by state of the automaton: what ends there
}

// anchorUse says that a literal belongs to a group of a rule, or is a cue.
type anchorUse struct {
	size   int   // of the literal
	rule   int32 // index in Pack.rules, or cueRule
	group  uint8
	all    uint8 // a bit for each group of the rule
	scopes Scope
}

// cueRule marks a cue word for the quotation discount.
const cueRule = -1

// FindAll returns the place of every match of r in t. It reads the whole text;
// Scanner.Scan finds the same matches faster, and tests compare the two.
func (r *Rule) FindAll(t Text) [][]int {
	if r.scopes&t.Scope == 0 {
		return nil
	}
	return r.re.FindAllIndex(t.Text, -1)
}

func lazily(expression string) func() *regexp.Regexp {
	return sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(expression) })
}

// Name returns the name of the pack.
func (p *Pack) Name() string { return p.name }

// Version returns the version of the content of the pack.
func (p *Pack) Version() string { return p.version }

// Rule returns the rule with this ID, or nil.
func (p *Pack) Rule(id string) *Rule { return p.byID[id] }

// Rules returns all rules, ordered by ID.
func (p *Pack) Rules() iter.Seq[*Rule] { return slices.Values(p.rules) }
