// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
)

const redacted = "[REDACTED]"

// Credentials is the raw authentication material the transport extracted.
// Only stage 1 reads it; the pipeline clears it after stage 1. Every way of
// printing or encoding it (slog, fmt verbs including %+v and %#v, JSON)
// yields "[REDACTED]".
type Credentials struct {
	BearerToken string              // HTTP Authorization header
	APIKey      string              // static agent key
	PeerCerts   []*x509.Certificate // mTLS client chain
}

// LogValue implements slog.LogValuer.
func (Credentials) LogValue() slog.Value { return slog.StringValue(redacted) }

// String implements fmt.Stringer.
func (Credentials) String() string { return redacted }

// GoString implements fmt.GoStringer.
func (Credentials) GoString() string { return redacted }

// Format implements fmt.Formatter for every verb.
func (Credentials) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// MarshalJSON implements json.Marshaler.
func (Credentials) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// Clear zeroes all fields. The pipeline calls it after stage 1.
func (c *Credentials) Clear() { *c = Credentials{} }

// Empty reports whether no material is present.
func (c Credentials) Empty() bool {
	return c.BearerToken == "" && c.APIKey == "" && len(c.PeerCerts) == 0
}
