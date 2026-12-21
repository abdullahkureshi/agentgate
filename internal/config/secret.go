// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
)

// redacted is what a Secret prints instead of its value.
const redacted = "[REDACTED]"

// secretRefPattern matches a secret field value: exactly one ${ENV_NAME}.
// It is the same pattern as $defs/secretRef in schemas/gateway.schema.json.
var secretRefPattern = regexp.MustCompile(`^\$\{[A-Z_][A-Z0-9_]*\}$`)

// errInlineSecret is returned when a secret field does not hold a reference.
// It deliberately does not include the value.
var errInlineSecret = errors.New("must be an environment variable reference ${ENV_NAME}; secrets are never written inline")

// Secret is a value read from an environment variable named in gateway.yaml
// as ${ENV_NAME}. It never prints, logs or marshals its value: every fmt
// verb and slog handler gets "[REDACTED]" and MarshalJSON returns the
// reference. Use Value to read the secret.
//
// == compares two Secrets by identity: copies are equal, but the same value
// loaded twice is not. Use Equal to compare values.
type Secret struct {
	env string
	// value is a pointer because fmt cannot call the methods below when a
	// Secret is in an unexported field of another struct. It then prints
	// the fields, and a nested pointer prints as an address. nil until Load
	// has expanded the reference.
	value *string
}

// Env returns the name of the environment variable, or "" when the field was
// not set.
func (s Secret) Env() string { return s.env }

// IsSet reports whether the field was set in the configuration.
func (s Secret) IsSet() bool { return s.env != "" }

// Value returns the secret. It is empty until Load has expanded it.
func (s Secret) Value() string {
	if s.value == nil {
		return ""
	}
	return *s.value
}

// Equal reports whether both Secrets have the same reference and value. The
// values are compared in constant time.
func (s Secret) Equal(other Secret) bool {
	return s.env == other.env && subtle.ConstantTimeCompare([]byte(s.Value()), []byte(other.Value())) == 1
}

// String implements fmt.Stringer without revealing the value.
func (s Secret) String() string {
	if !s.IsSet() {
		return ""
	}
	return redacted
}

// Format implements fmt.Formatter, so that verbs that do not use String,
// such as %d, do not reveal the value either. Flags and width are ignored.
func (s Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

// GoString implements fmt.GoStringer without revealing the value.
func (s Secret) GoString() string { return s.String() }

// LogValue implements slog.LogValuer without revealing the value.
func (s Secret) LogValue() slog.Value { return slog.StringValue(s.String()) }

// MarshalJSON writes the ${ENV_NAME} reference, never the value.
func (s Secret) MarshalJSON() ([]byte, error) {
	if !s.IsSet() {
		return []byte(`""`), nil
	}
	return json.Marshal("${" + s.env + "}")
}

// UnmarshalJSON accepts only a ${ENV_NAME} reference. The value is filled in
// later by Load. On error the input is not echoed.
func (s *Secret) UnmarshalJSON(b []byte) error {
	var raw string
	if err := json.Unmarshal(b, &raw); err != nil {
		return errInlineSecret
	}
	if !secretRefPattern.MatchString(raw) {
		return errInlineSecret
	}
	*s = Secret{env: raw[2 : len(raw)-1]}
	return nil
}
