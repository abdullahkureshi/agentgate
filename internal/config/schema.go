// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"

	"github.com/abdullahkureshi/agentgate/schemas"
)

// compiledSchema compiles the embedded gateway schema once. The schema and
// the draft 2020-12 metaschema are both built in, so nothing is fetched.
var compiledSchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	return compileSchema(schemas.Gateway())
})

func compileSchema(src []byte) (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(src))
	if err != nil {
		return nil, fmt.Errorf("config: parse gateway schema: %w", err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(schemas.GatewayURL, doc); err != nil {
		return nil, fmt.Errorf("config: load gateway schema: %w", err)
	}
	sch, err := c.Compile(schemas.GatewayURL)
	if err != nil {
		return nil, fmt.Errorf("config: compile gateway schema: %w", err)
	}
	return sch, nil
}

// keyPaths gives the field path of every map whose keys the schema checks
// with propertyNames, by the location of that keyword in the schema.
//
// jsonschema v6.0.3 reports these errors with an InstanceLocation that
// shares memory with the locations of sibling fields, so it can be
// overwritten with another field's path before Validate returns. The schema
// location is a string and is reliable. TestSchemaLocationsReliable fails
// when the schema gains a propertyNames that is missing here.
var keyPaths = map[string][]string{
	schemas.GatewayURL + "#/$defs/limits/properties/per_agent/propertyNames": {"limits", "per_agent"},
	schemas.GatewayURL + "#/$defs/limits/properties/per_tool/propertyNames":  {"limits", "per_tool"},
}

// validateSchema checks tree against the gateway schema and returns one
// problem per failed keyword.
func validateSchema(tree any) []FieldError {
	sch, err := compiledSchema()
	if err != nil {
		// The schema is embedded and covered by tests; fail closed anyway.
		return []FieldError{{Reason: err.Error()}}
	}
	return schemaProblems(sch.Validate(tree))
}

// schemaProblems flattens a validation error into its leaf problems.
func schemaProblems(err error) []FieldError {
	if err == nil {
		return nil
	}
	var verr *jsonschema.ValidationError
	if !errors.As(err, &verr) {
		return []FieldError{{Reason: "schema validation failed"}}
	}
	var out []FieldError
	var walk func(*jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if _, isKey := e.ErrorKind.(*kind.PropertyNames); isKey {
			// Not e.InstanceLocation, see keyPaths. An unknown location
			// is reported at the root: still an error, never a wrong field.
			out = append(out, FieldError{Path: formatPath(keyPaths[e.SchemaURL]), Reason: describe(e.ErrorKind)})
			return
		}
		if len(e.Causes) == 0 {
			reason := describe(e.ErrorKind)
			if k, unknown := e.ErrorKind.(*kind.AdditionalProperties); unknown {
				switch {
				case isAgent(e.InstanceLocation):
					reason += "; an agent has only name, groups and key_sha256, and the key itself is never written here"
				case isEnv(e.InstanceLocation):
					reason = "invalid variable name " + describeKeys(k.Properties)
				}
			}
			out = append(out, FieldError{Path: formatPath(e.InstanceLocation), Reason: reason})
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(verr)
	return out
}

// isEnv reports whether path is the env map of an upstream.
func isEnv(path []string) bool { return len(path) == 3 && path[0] == "upstreams" && path[2] == "env" }

// describe turns a schema error into a reason. Values from the document are
// never included, because a misplaced secret could be one of them; the
// expected values from the schema are, and so are names of keys, unless they
// may hold a value (see showKey).
func describe(k jsonschema.ErrorKind) string {
	switch k := k.(type) {
	case *kind.Type:
		return fmt.Sprintf("must be %s, not %s", strings.Join(k.Want, " or "), k.Got)
	case *kind.Required:
		return "missing required field " + joinQuoted(k.Missing)
	case *kind.AdditionalProperties:
		return "unknown field " + describeKeys(k.Properties)
	case *kind.Enum:
		want := make([]string, 0, len(k.Want))
		for _, w := range k.Want {
			want = append(want, fmt.Sprintf("%q", fmt.Sprint(w)))
		}
		return "must be one of " + strings.Join(want, ", ")
	case *kind.Pattern:
		return patternReason(k.Want)
	case *kind.Format:
		if k.Want == "date-time" {
			return dateTimeReason
		}
		return "must be a valid " + k.Want
	case *kind.MinItems:
		return fmt.Sprintf("must have at least %d item(s)", k.Want)
	case *kind.MinProperties:
		return fmt.Sprintf("must have at least %d field(s)", k.Want)
	case *kind.MaxProperties:
		return fmt.Sprintf("must have at most %d field(s)", k.Want)
	case *kind.MinLength:
		return "must not be empty"
	case *kind.UniqueItems:
		return fmt.Sprintf("items %d and %d are the same", k.Duplicates[0], k.Duplicates[1])
	case *kind.PropertyNames:
		return "invalid key " + describeKeys([]string{k.Property})
	case *kind.Minimum:
		return "must be at least " + ratString(k.Want)
	case *kind.ExclusiveMinimum:
		return "must be greater than " + ratString(k.Want)
	case *kind.Maximum:
		return "must be at most " + ratString(k.Want)
	default:
		return "does not match the schema (" + strings.Join(k.KeywordPath(), "/") + ")"
	}
}

const (
	// dateTimePattern is the pattern of fail_open.until in the schema. It
	// narrows the date-time format to what time.Time can decode: RFC 3339
	// also allows lower case t and z and leap seconds, Go does not.
	dateTimePattern = `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:[0-5]\d(\.\d+)?(Z|[+-]\d{2}:\d{2})$`
	dateTimeReason  = "must be a valid date-time (RFC 3339 with upper case T and Z and no leap second, for example 2026-12-17T08:00:00Z)"
)

// patternReason explains a pattern failure without echoing the value.
func patternReason(pattern string) string {
	switch pattern {
	case secretRefPattern.String():
		return errInlineSecret.Error()
	case dateTimePattern:
		return dateTimeReason
	case keyHashPattern.String():
		return errNotKeyHash.Error()
	case agentPattern, serverPattern, toolPattern:
		return patternRule
	case `^https?://`:
		return "must be an http:// or https:// URL"
	default:
		return "must match the pattern " + pattern
	}
}

// ratString formats a schema bound: 1 or 0.5, not 1/1.
func ratString(r *big.Rat) string {
	if r.IsInt() {
		return r.Num().String()
	}
	f, _ := r.Float64()
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// describeKeys lists keys of the document in a stable order, without those
// that showKey hides.
func describeKeys(keys []string) string {
	shown := make([]string, 0, len(keys))
	for _, k := range keys {
		if showKey(k) {
			shown = append(shown, k)
		}
	}
	slices.Sort(shown)
	out := joinQuoted(shown)
	if len(shown) == len(keys) {
		return out
	}
	if out != "" {
		out += " and another "
	}
	return out + `(name not shown because it has unexpected characters; check for a missing space after ":")`
}

func joinQuoted(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = fmt.Sprintf("%q", s)
	}
	return strings.Join(q, ", ")
}
