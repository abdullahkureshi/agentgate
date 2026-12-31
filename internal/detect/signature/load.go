// SPDX-License-Identifier: Apache-2.0

package signature

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
	"go.yaml.in/yaml/v3"

	"github.com/abdullahkureshi/agentgate/internal/detect/normalise"
	"github.com/abdullahkureshi/agentgate/rules"
	"github.com/abdullahkureshi/agentgate/schemas"
)

const (
	headerFile   = "pack.yaml"
	maxFiles     = 32
	maxFileBytes = 256 << 10
	maxRules     = 500
	minAnchor    = 3 // unless it is punctuation only
	maxAnchor    = 32
)

// LoadError says what is wrong with a rule pack. It never holds the text of a
// pattern or of an example.
type LoadError struct {
	File   string // empty for a problem of the whole pack
	Rule   string // rule ID, or rules[3] when the rule has no valid ID
	Field  string
	Reason string
}

func (e *LoadError) Error() string {
	parts := []string{"rule pack"}
	for _, p := range []string{e.File, e.Rule, e.Field, e.Reason} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ": ")
}

type header struct {
	Schema    int               `json:"schema"`
	Pack      string            `json:"pack"`
	Version   string            `json:"version"`
	Fragments map[string]string `json:"fragments"`
	QuoteCues []string          `json:"quote_cues"`
}

type ruleFile struct {
	Rules []ruleSource `json:"rules"`
}

type ruleSource struct {
	ID          string     `json:"id"`
	Category    Category   `json:"category"`
	Description string     `json:"description"`
	Score       float64    `json:"score"`
	Scopes      []string   `json:"scopes"`
	Atlas       string     `json:"atlas"`
	Quotable    *bool      `json:"quotable"`
	Anchors     [][]string `json:"anchors"`
	Pattern     string     `json:"pattern"`
	Positive    []string   `json:"positive"`
	Negative    []string   `json:"negative"`
}

// Embedded returns the pack that is built into the binary.
var Embedded = sync.OnceValues(func() (*Pack, error) { return Load(rules.Injection()) })

// Load reads a rule pack: the header pack.yaml and the other *.yaml files at the
// root of fsys. It returns either a complete pack or a *LoadError with the first
// problem.
func Load(fsys fs.FS) (*Pack, error) {
	files, err := fs.Glob(fsys, "*.yaml")
	if err != nil || !slices.Contains(files, headerFile) {
		return nil, &LoadError{Reason: "no " + headerFile}
	}
	if len(files) > maxFiles {
		return nil, &LoadError{Reason: fmt.Sprintf("more than %d files", maxFiles)}
	}
	var h header
	if err := decodeFile(fsys, headerFile, "header", &h); err != nil {
		return nil, err
	}
	b := &builder{pack: &Pack{name: h.Pack, version: h.Version, byID: make(map[string]*Rule)}, fragments: h.Fragments}
	for i, cue := range h.QuoteCues {
		if reason := checkLiteral(cue); reason != "" {
			return nil, &LoadError{File: headerFile, Field: fmt.Sprintf("quote_cues[%d]", i), Reason: reason}
		}
	}
	b.cues = h.QuoteCues
	for name, text := range h.Fragments {
		if gapName.MatchString(name) || name == "g" {
			return nil, &LoadError{File: headerFile, Field: "fragments." + name, Reason: "the name is reserved for gaps"}
		}
		if placeholder.MatchString(text) {
			return nil, &LoadError{File: headerFile, Field: "fragments." + name, Reason: "must not use another fragment"}
		}
	}
	for _, file := range files {
		if file == headerFile {
			continue
		}
		var f ruleFile
		if err := decodeFile(fsys, file, "ruleFile", &f); err != nil {
			return nil, err
		}
		for _, src := range f.Rules {
			if err := b.add(src); err != nil {
				err.File, err.Rule = file, src.ID
				return nil, err
			}
		}
	}
	return b.build()
}

// decodeFile reads one YAML file, checks it against a definition of the schema
// and decodes it into dst.
func decodeFile(fsys fs.FS, file, definition string, dst any) error {
	fail := func(reason string) error { return &LoadError{File: file, Reason: reason} }
	f, err := fsys.Open(file)
	if err != nil {
		return fail("cannot be read")
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return fail("cannot be read")
	}
	if len(data) > maxFileBytes {
		return fail(fmt.Sprintf("larger than %d bytes", maxFileBytes))
	}
	tree, reason := parseYAML(data)
	if reason != "" {
		return fail(reason)
	}
	sch, err := compiledSchema(definition)
	if err != nil {
		return fail("the schema of the pack is invalid")
	}
	if err := sch.Validate(tree); err != nil {
		return schemaError(file, tree, err)
	}
	encoded, err := json.Marshal(tree)
	if err != nil {
		return fail("cannot be decoded")
	}
	dec := json.NewDecoder(bytes.NewReader(encoded))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fail("cannot be decoded")
	}
	return nil
}

func compiledSchema(definition string) (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.InjectionRules()))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(schemas.InjectionRulesURL, doc); err != nil {
		return nil, err
	}
	return c.Compile(schemas.InjectionRulesURL + "#/$defs/" + definition)
}

// schemaError returns the first problem of a validation error.
func schemaError(file string, tree any, err error) error {
	out := &LoadError{File: file, Reason: "does not match the schema"}
	var verr *jsonschema.ValidationError
	if !errors.As(err, &verr) {
		return out
	}
	for len(verr.Causes) > 0 {
		verr = verr.Causes[0]
	}
	switch k := verr.ErrorKind.(type) {
	case *kind.Required:
		out.Reason = "missing " + strings.Join(k.Missing, ", ")
	case *kind.AdditionalProperties:
		out.Reason = "unknown field " + strconv.Quote(cut(k.Properties[0]))
	default:
		if words := verr.ErrorKind.KeywordPath(); len(words) > 0 {
			out.Reason = "does not match the schema (" + words[len(words)-1] + ")"
		}
	}

	at := verr.InstanceLocation
	if len(at) > 1 && at[0] == "rules" {
		out.Rule = "rules[" + at[1] + "]"
		if id := ruleID(tree, at[1]); id != "" {
			out.Rule = id
		}
		at = at[2:]
	}
	for i, part := range at {
		if _, err := strconv.Atoi(part); err == nil {
			out.Field += "[" + part + "]"
			continue
		}
		if i > 0 {
			out.Field += "."
		}
		out.Field += cut(part)
	}
	return out
}

func cut(name string) string { return name[:min(len(name), 32)] }

var validID = regexp.MustCompile(`^inj-[a-z]+-[0-9]{3}$`)

// ruleID returns the ID of a rule that failed the schema, when it has one.
func ruleID(tree any, index string) string {
	i, err := strconv.Atoi(index)
	list, _ := tree.(map[string]any)["rules"].([]any)
	if err != nil || i >= len(list) {
		return ""
	}
	rule, _ := list[i].(map[string]any)
	if id, _ := rule["id"].(string); validID.MatchString(id) {
		return id
	}
	return ""
}

var yamlLine = regexp.MustCompile(`line [0-9]+`)

// parseYAML returns the JSON value of a file with one plain YAML document.
// The text of a parser error can quote the file, so only its line is kept.
func parseYAML(data []byte) (tree any, reason string) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc, extra yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, strings.TrimSpace("invalid YAML " + yamlLine.FindString(err.Error()))
	}
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, "must hold exactly one YAML document"
	}
	tree, bad, reason := jsonValue(doc.Content[0])
	if reason != "" {
		return nil, fmt.Sprintf("invalid YAML line %d: %s", bad.Line, reason)
	}
	return tree, ""
}

// jsonValue converts a node, or returns the node that has no JSON form.
func jsonValue(n *yaml.Node) (v any, bad *yaml.Node, reason string) {
	if n.Anchor != "" || n.Kind == yaml.AliasNode {
		return nil, n, "anchors and aliases are not supported"
	}
	switch n.Kind {
	case yaml.MappingNode:
		obj := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
				return nil, key, "keys must be strings"
			}
			if _, dup := obj[key.Value]; dup {
				return nil, key, "duplicate key"
			}
			if obj[key.Value], bad, reason = jsonValue(n.Content[i+1]); reason != "" {
				return nil, bad, reason
			}
		}
		return obj, nil, ""
	case yaml.SequenceNode:
		list := make([]any, len(n.Content))
		for i, item := range n.Content {
			if list[i], bad, reason = jsonValue(item); reason != "" {
				return nil, bad, reason
			}
		}
		return list, nil, ""
	}
	switch n.Tag {
	case "!!str":
		return n.Value, nil, ""
	case "!!bool":
		return n.Value == "true", nil, ""
	case "!!int", "!!float":
		if json.Valid([]byte(n.Value)) {
			return json.Number(n.Value), nil, ""
		}
	}
	return nil, n, "unsupported value"
}

// checkLiteral returns what is wrong with an anchor or a cue.
func checkLiteral(s string) string {
	word := func(r rune) bool { return !unicode.IsPunct(r) && !unicode.IsSymbol(r) }
	if len(s) > maxAnchor || (len(s) < minAnchor && strings.ContainsFunc(s, word)) {
		return fmt.Sprintf("must have %d to %d bytes, or fewer without letters", minAnchor, maxAnchor)
	}
	var n normalise.Normaliser
	n.Reset(context.Background())
	if got, err := n.Append(nil, []byte(s)); err != nil || string(got) != s {
		return "is not in normalised form"
	}
	return ""
}

// builder collects the rules of a pack.
type builder struct {
	pack      *Pack
	fragments map[string]string
	cues      []string
	sources   []ruleSource // in the order of pack.rules
}

func (b *builder) add(src ruleSource) *LoadError {
	fail := func(field, reason string) *LoadError { return &LoadError{Field: field, Reason: reason} }
	if b.pack.byID[src.ID] != nil {
		return fail("id", "duplicate ID")
	}
	if len(b.pack.rules) == maxRules {
		return fail("", fmt.Sprintf("more than %d rules", maxRules))
	}
	r := &Rule{ID: src.ID, Category: src.Category, Description: src.Description, Atlas: src.Atlas,
		Score: int(math.Round(src.Score * 100)), category: slices.Index(categories, src.Category)}
	for _, name := range src.Scopes {
		r.scopes |= scopeNames[name]
	}
	r.quotable = !neverQuotable[src.Category]
	if src.Quotable != nil {
		if *src.Quotable && !r.quotable {
			return fail("quotable", "must not be true in this category")
		}
		r.quotable = *src.Quotable
	}
	for i, group := range src.Anchors {
		for j, a := range group {
			if reason := checkLiteral(a); reason != "" {
				return fail(fmt.Sprintf("anchors[%d][%d]", i, j), reason)
			}
		}
	}
	expanded, err := expand(src.Pattern, b.fragments)
	if err != nil {
		return fail("pattern", err.Error())
	}
	if r.re, r.size, err = compile(expanded); err != nil {
		return fail("pattern", err.Error())
	}
	r.behind = lazily(`\A(?s:.)(?:` + expanded + `)`)
	b.pack.byID[r.ID] = r
	b.pack.rules = append(b.pack.rules, r)
	b.sources = append(b.sources, src)
	return nil
}

func (b *builder) build() (*Pack, error) {
	p := b.pack
	if len(p.rules) == 0 {
		return nil, &LoadError{Reason: "no rules"}
	}
	slices.SortFunc(p.rules, func(x, y *Rule) int { return cmp.Compare(x.ID, y.ID) })
	slices.SortFunc(b.sources, func(x, y ruleSource) int { return cmp.Compare(x.ID, y.ID) })

	ids := make(map[string]int)
	var literals []string
	var uses [][]anchorUse // by literal
	use := func(literal string, u anchorUse) {
		id, ok := ids[literal]
		if !ok {
			id = len(literals)
			ids[literal] = id
			literals = append(literals, literal)
			uses = append(uses, nil)
		}
		u.size = len(literal)
		uses[id] = append(uses[id], u)
	}
	for _, cue := range b.cues {
		use(cue, anchorUse{rule: cueRule})
	}
	for i, src := range b.sources {
		p.rules[i].index = i
		p.rules[i].groups = len(src.Anchors)
		for g, group := range src.Anchors {
			for _, a := range group {
				use(a, anchorUse{rule: int32(i), group: uint8(g), all: 1<<len(src.Anchors) - 1, scopes: p.rules[i].scopes})
			}
		}
	}
	p.automaton = newAutomaton(literals)
	p.uses = make([][]anchorUse, len(p.automaton.ends))
	for state, ids := range p.automaton.ends {
		for _, id := range ids {
			p.uses[state] = append(p.uses[state], uses[id]...)
		}
	}
	return p, nil
}
