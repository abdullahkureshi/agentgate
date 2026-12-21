// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"errors"
	"math"
	"strconv"
	"strings"

	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// ErrInvalidResult matches every *ResultError with errors.Is.
var ErrInvalidResult = errors.New("invalid result")

// ResultError reports a result from the upstream server that does not match
// the MCP schema. Its message is a fixed template; the caller maps it to an
// upstream protocol error and never relays the upstream's text.
type ResultError struct {
	msg string
}

// Error returns the fixed message.
func (e *ResultError) Error() string { return e.msg }

// Is reports whether target is ErrInvalidResult.
func (e *ResultError) Is(target error) bool { return target == ErrInvalidResult }

// Fixed descriptions of what a member must be.
const (
	wantString         = "a string"
	wantNonEmpty       = "a non-empty string"
	wantVersion        = "a non-empty string of at most 64 bytes"
	wantObject         = "an object"
	wantArray          = "an array"
	wantObjectArray    = "an array of objects"
	wantStringArray    = "an array of strings"
	wantBool           = "a boolean"
	wantNonNegative    = "a non-negative number"
	wantCacheScope     = `"public" or "private"`
	wantComplete       = `"complete"`
	wantInputRequired  = `"input_required"`
	wantPresent        = "present"
	wantAbsent         = "absent from this type of result"
	wantResultType     = `"complete" or "input_required"`
	wantStringOrInt    = "a string or an integer"
	wantExactName      = "spelled exactly, without case variants"
	wantTextOrBlob     = `exactly one of "text" or "blob"`
	msgParamsNotObject = "invalid params: params must be an object"
	msgResultNotObject = "invalid result: result must be an object"
)

// decoder reads typed members from an Object and records the first error.
// path is a fixed prefix built from spec member names and indexes only.
type decoder struct {
	obj    Object
	result bool
	path   string
	err    error
}

// root parses raw as the params (result false) or result object. Absent
// params (nil) count as {}; an absent result is invalid.
func root(raw []byte, result bool) (*decoder, error) {
	d := &decoder{result: result}
	if raw == nil && !result {
		return d, nil
	}
	obj, err := parseObject(bytes.Clone(raw))
	if err != nil {
		if result {
			return nil, &ResultError{msg: msgResultNotObject}
		}
		return nil, jsonrpc.InvalidParams(msgParamsNotObject)
	}
	d.obj = obj
	return d, nil
}

// fail records a "<field> must be <want>" error for the member key.
func (d *decoder) fail(key, want string) {
	if d.err != nil {
		return
	}
	field := d.path + key
	if d.result {
		d.err = &ResultError{msg: `invalid result: "` + field + `" must be ` + want}
		return
	}
	d.err = jsonrpc.InvalidParams(`invalid params: "` + field + `" must be ` + want)
}

// child returns a decoder for the object value of key, sharing the error.
func (d *decoder) child(key string, obj Object) *decoder {
	return &decoder{obj: obj, result: d.result, path: d.path + key + "."}
}

// adopt copies a child's error into d.
func (d *decoder) adopt(c *decoder) {
	if d.err == nil {
		d.err = c.err
	}
}

// get returns the raw value of the member key. Views must read every member
// through get, directly or through the typed readers below, because it also
// rejects case variants: another member whose name equals key under Unicode
// case folding ("Name", or "argument\u017f" for "arguments"). A peer that
// matches names case-insensitively, as encoding/json does, would read that
// member instead of the one AgentGate inspects. The error names key only,
// never the variant.
func (d *decoder) get(key string) ([]byte, bool) {
	var v []byte
	found := false
	for _, m := range d.obj.members {
		if m.Key == key {
			v, found = m.Value, true
		} else if strings.EqualFold(m.Key, key) {
			d.fail(key, wantExactName)
			return nil, false
		}
	}
	return v, found
}

// known rejects case variants of members that the protocol defines at this
// level but that the view does not read, or reads only in some cases.
func (d *decoder) known(keys ...string) {
	for _, key := range keys {
		d.get(key)
	}
}

// idToken checks that the optional member key is a string or an integer.
func (d *decoder) idToken(key string) {
	if v, ok := d.get(key); ok && !jsonrpc.ValidIDToken(v) {
		d.fail(key, wantStringOrInt)
	}
}

func (d *decoder) str(key string, required bool, want string) (string, bool) {
	v, ok := d.get(key)
	if !ok {
		if required {
			d.fail(key, want)
		}
		return "", false
	}
	s, ok := jsonrpc.UnquoteString(v)
	if !ok || (want == wantNonEmpty && s == "") || (want == wantVersion && (s == "" || len(s) > MaxVersionBytes)) {
		d.fail(key, want)
		return "", false
	}
	return s, true
}

func (d *decoder) object(key string, required bool) (Object, bool) {
	v, ok := d.get(key)
	if !ok {
		if required {
			d.fail(key, wantObject)
		}
		return Object{}, false
	}
	if v[0] != '{' {
		d.fail(key, wantObject)
		return Object{}, false
	}
	obj, err := parseObject(v)
	if err != nil {
		d.fail(key, wantObject)
		return Object{}, false
	}
	return obj, true
}

func (d *decoder) array(key string, required bool) ([][]byte, bool) {
	v, ok := d.get(key)
	if !ok {
		if required {
			d.fail(key, wantArray)
		}
		return nil, false
	}
	if v[0] != '[' {
		d.fail(key, wantArray)
		return nil, false
	}
	es, err := jsonrpc.SplitArray(v)
	if err != nil {
		d.fail(key, wantArray)
		return nil, false
	}
	return es, true
}

// boolean returns nil when the member is absent.
func (d *decoder) boolean(key string) *bool {
	v, ok := d.get(key)
	if !ok {
		return nil
	}
	var b bool
	switch string(v) {
	case "true":
		b = true
	case "false":
	default:
		d.fail(key, wantBool)
		return nil
	}
	return &b
}

// nonNegative reads a non-negative JSON number, floored and capped at
// math.MaxInt64.
func (d *decoder) nonNegative(key string) (int64, bool) {
	v, ok := d.get(key)
	if !ok {
		return 0, false
	}
	if v[0] == '-' || v[0] < '0' || v[0] > '9' {
		d.fail(key, wantNonNegative)
		return 0, false
	}
	f, err := strconv.ParseFloat(string(v), 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		d.fail(key, wantNonNegative)
		return 0, false
	}
	if f >= math.MaxInt64 || math.IsInf(f, 1) {
		return math.MaxInt64, true
	}
	return int64(f), true
}

// implementation decodes an Implementation object (clientInfo, serverInfo).
func (d *decoder) implementation(key string, required bool) (Implementation, bool) {
	obj, ok := d.object(key, required)
	if !ok {
		return Implementation{}, false
	}
	c := d.child(key, obj)
	impl := decodeImplementation(c)
	d.adopt(c)
	return impl, d.err == nil
}

// Implementation describes a client or server: name, title, version and
// the optional description and website. Other members such as icons are kept
// in Object.
type Implementation struct {
	Name        string
	Title       string
	Version     string
	Description string
	WebsiteURL  string
	obj         Object
}

// Object returns the implementation's raw members.
func (i Implementation) Object() Object { return i.obj }

func decodeImplementation(d *decoder) Implementation {
	impl := Implementation{obj: d.obj}
	d.known("icons")
	impl.Name, _ = d.str("name", true, wantString)
	impl.Version, _ = d.str("version", true, wantString)
	impl.Title, _ = d.str("title", false, wantString)
	impl.Description, _ = d.str("description", false, wantString)
	impl.WebsiteURL, _ = d.str("websiteUrl", false, wantString)
	return impl
}
