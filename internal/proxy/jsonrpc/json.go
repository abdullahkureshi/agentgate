// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import "errors"

// Errors returned by SplitObject and SplitArray when the value is valid JSON
// of another type.
var (
	ErrNotObject = errors.New("jsonrpc: value is not a JSON object")
	ErrNotArray  = errors.New("jsonrpc: value is not a JSON array")
)

// Valid checks that b is one strict JSON value under the same rules as
// Parse (no duplicate keys, valid UTF-8, no unpaired surrogates, no BOM, no
// trailing data, depth at most maxDepth; zero means DefaultMaxDepth). It
// returns a -32700 *Error, or ErrInvalidLimits for a bad maxDepth.
func Valid(b []byte, maxDepth int) error {
	lim, err := Limits{MaxDepth: maxDepth}.withDefaults()
	if err != nil {
		return err
	}
	if e := validate(b, lim.MaxDepth); e != nil {
		return e
	}
	return nil
}

// SplitObject checks raw with Valid (default depth) and returns the members
// of the object in input order. The member slices alias raw. It returns
// ErrNotObject when raw is valid JSON but not an object.
func SplitObject(raw []byte) ([]Member, error) {
	if e := validate(raw, DefaultMaxDepth); e != nil {
		return nil, e
	}
	if raw[skipWS(raw, 0)] != '{' {
		return nil, ErrNotObject
	}
	return splitObject(raw, 0), nil
}

// SplitArray checks raw with Valid (default depth) and returns the elements
// of the array in input order. The element slices alias raw. It returns
// ErrNotArray when raw is valid JSON but not an array.
func SplitArray(raw []byte) ([][]byte, error) {
	if e := validate(raw, DefaultMaxDepth); e != nil {
		return nil, e
	}
	if raw[skipWS(raw, 0)] != '[' {
		return nil, ErrNotArray
	}
	return splitArray(raw, 0, 0), nil
}

// UnquoteString decodes v when it is a valid JSON string token, quotes
// included, and reports false otherwise.
func UnquoteString(v []byte) (string, bool) {
	if validate(v, 1) != nil || len(v) == 0 || v[0] != '"' {
		return "", false
	}
	return unquote(v)
}

// ValidIDToken reports whether v is a JSON token that a message ID can have: a
// string, or an integer of at most 20 digits without fraction or exponent.
// MCP uses the same type for progress tokens and subscription IDs.
func ValidIDToken(v []byte) bool {
	return validate(v, 1) == nil && validRequestID(ID{raw: string(v)})
}

// IDFromToken returns the ID with this JSON token, for example the requestId of
// a cancellation. It is false for a token that ValidIDToken refuses.
func IDFromToken(v []byte) (ID, bool) {
	if !ValidIDToken(v) {
		return ID{}, false
	}
	return ID{raw: string(v)}, true
}

// AppendQuoted appends s to dst as a JSON string. Invalid UTF-8 bytes are
// replaced by U+FFFD, so the output is always valid JSON.
func AppendQuoted(dst []byte, s string) []byte { return appendQuoted(dst, s) }
