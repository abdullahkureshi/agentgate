// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"errors"
	"unicode/utf8"

	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// ErrInvalidMember is returned by Object.With for a value that is not one
// strict JSON value or a key that is not valid UTF-8.
var ErrInvalidMember = errors.New("mcp: member is not valid JSON")

// Object is a JSON object with its members in input order and their values
// exactly as received. The zero value is the empty object.
//
// Values can hold raw line breaks between tokens. Send them only inside a
// message written by jsonrpc.Encode, which removes them.
//
// Object is immutable: With returns a modified copy. The byte slices it
// returns alias its own buffer, which is a copy of the input; callers must
// not modify them.
type Object struct {
	// raw is the original input, or nil after With.
	raw     []byte
	members []jsonrpc.Member
}

// ParseObject copies raw, checks it as strict JSON and returns its members.
// It returns a *jsonrpc.Error (-32700) for invalid JSON and
// jsonrpc.ErrNotObject for valid JSON of another type.
func ParseObject(raw []byte) (Object, error) {
	return parseObject(bytes.Clone(raw))
}

// parseObject is ParseObject without the copy, for buffers this package
// already owns.
func parseObject(raw []byte) (Object, error) {
	ms, err := jsonrpc.SplitObject(raw)
	if err != nil {
		return Object{}, err
	}
	return Object{raw: raw, members: ms}, nil
}

// Len returns the number of members.
func (o Object) Len() int { return len(o.members) }

// Keys returns the member names in order.
func (o Object) Keys() []string {
	out := make([]string, len(o.members))
	for i, m := range o.members {
		out[i] = m.Key
	}
	return out
}

// Get returns the raw value of the member named key, spelled exactly like that.
//
// Get does NOT check for case variants: with {"task":1,"Task":2} it returns 1
// and says nothing about the other member, which a peer that ignores case would
// use. The decoders reject variants of the members they recognise. A stage that
// acts on any other member must read it through a decoder in this package,
// not through Get. Get cannot do the check itself, because an Object also holds
// free-form values in which "a" and "A" are different, valid names.
func (o Object) Get(key string) ([]byte, bool) {
	for _, m := range o.members {
		if m.Key == key {
			return m.Value, true
		}
	}
	return nil, false
}

// Has reports whether the object has a member named key.
func (o Object) Has(key string) bool {
	_, ok := o.Get(key)
	return ok
}

// With returns a copy of o with the member named key set to value: replaced
// in place when present, appended otherwise. o is unchanged and the other
// members stay byte-exact. value must be one strict JSON value and key valid
// UTF-8: an invalid byte would be written as U+FFFD, which another member may
// already be named.
func (o Object) With(key string, value []byte) (Object, error) {
	if !utf8.ValidString(key) || jsonrpc.Valid(value, 0) != nil {
		return Object{}, ErrInvalidMember
	}
	v := bytes.TrimSpace(bytes.Clone(value))
	ms := make([]jsonrpc.Member, len(o.members), len(o.members)+1)
	copy(ms, o.members)
	for i := range ms {
		if ms[i].Key == key {
			ms[i].Value = v
			return Object{members: ms}, nil
		}
	}
	ms = append(ms, jsonrpc.Member{Key: key, RawKey: jsonrpc.AppendQuoted(nil, key), Value: v})
	return Object{members: ms}, nil
}

// Raw returns the object's JSON: the original input when the object came
// from ParseObject or a decoder, or the compact encoding after With.
func (o Object) Raw() []byte {
	if o.raw != nil {
		return o.raw
	}
	b, _ := o.MarshalJSON()
	return b
}

// MarshalJSON writes the members in order as a compact object. Member names
// and values are written exactly as received. json.Marshal does not keep them
// so: it compacts and HTML-escapes what this method returns. Use Raw for the
// bytes to forward.
func (o Object) MarshalJSON() ([]byte, error) {
	n := 2
	for _, m := range o.members {
		n += len(m.RawKey) + len(m.Value) + 2
	}
	out := make([]byte, 0, n)
	out = append(out, '{')
	for i, m := range o.members {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, m.RawKey...)
		out = append(out, ':')
		out = append(out, m.Value...)
	}
	return append(out, '}'), nil
}
