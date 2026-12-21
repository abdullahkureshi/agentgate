// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"unicode/utf8"
)

// ErrEncode is returned by Encode for a message that cannot be written as a
// valid JSON-RPC 2.0 message. It is a gateway bug: map it to InternalError.
var ErrEncode = errors.New("jsonrpc: cannot encode invalid message")

// Encode writes m as compact JSON with the envelope members in a fixed
// order: jsonrpc, id, method, params for requests and notifications;
// jsonrpc, id, result or error for responses. Unknown envelope members of the
// parsed input are not written.
//
// The output is always one line. The id token, params, result and error.data
// are copied byte-exact, except that each raw CR or LF becomes one space.
// Those bytes can only be whitespace between tokens, so the JSON value and
// the length stay the same. MCP's stdio transport frames messages by newline:
// a line break copied from an HTTP body would let the sender smuggle in a
// second message that was never inspected.
//
// Encode checks the message first, so it never writes invalid JSON: raw
// values must be strict JSON, a request needs a string or integer ID and a
// non-empty method, and a response needs exactly one of Result and Error.
func Encode(m Message) ([]byte, error) {
	return appendMessage(nil, m)
}

// EncodeBatch writes the batch as a JSON array in element order, on one line
// like Encode. It fails if an element is a rejection: rejected elements have no
// message to forward.
func EncodeBatch(b *Batch) ([]byte, error) {
	if b == nil || len(b.Elements) == 0 {
		return nil, ErrEncode
	}
	out := []byte{'['}
	for i, e := range b.Elements {
		if e.Rejection != nil || e.Message == nil {
			return nil, ErrEncode
		}
		if i > 0 {
			out = append(out, ',')
		}
		var err error
		if out, err = appendMessage(out, e.Message); err != nil {
			return nil, err
		}
	}
	return append(out, ']'), nil
}

// BatchResponse writes the responses to a batch as one JSON array on one
// line, skipping nil entries (the notifications, which get no response). It
// returns nil and no error when nothing is left: then nothing must be sent.
func BatchResponse(rs []*Response) ([]byte, error) {
	var out []byte
	for _, r := range rs {
		if r == nil {
			continue
		}
		if out == nil {
			out = []byte{'['}
		} else {
			out = append(out, ',')
		}
		var err error
		if out, err = appendMessage(out, r); err != nil {
			return nil, err
		}
	}
	if out == nil {
		return nil, nil
	}
	return append(out, ']'), nil
}

// The MarshalJSON methods let a message be part of a larger JSON value. Use
// Encode to forward one: json.Marshal compacts and HTML-escapes their output,
// so the bytes change although the value does not.

// MarshalJSON implements json.Marshaler with Encode.
func (r *Request) MarshalJSON() ([]byte, error) { return Encode(r) }

// MarshalJSON implements json.Marshaler with Encode.
func (n *Notification) MarshalJSON() ([]byte, error) { return Encode(n) }

// MarshalJSON implements json.Marshaler with Encode.
func (r *Response) MarshalJSON() ([]byte, error) { return Encode(r) }

const versionMember = `{"jsonrpc":"2.0"`

// appendMessage appends m to dst as one line. Every encoder goes through it.
func appendMessage(dst []byte, m Message) ([]byte, error) {
	start := len(dst)
	dst, err := appendEnvelope(dst, m)
	if err != nil {
		return nil, err
	}
	replaceLineBreaks(dst[start:])
	return dst, nil
}

// replaceLineBreaks replaces each raw CR and LF in b, which must be valid
// JSON, with a space. Strings hold line breaks only as escapes (\n), so only
// whitespace between tokens changes.
func replaceLineBreaks(b []byte) {
	for _, c := range []byte{'\n', '\r'} {
		for i := 0; ; i++ {
			n := bytes.IndexByte(b[i:], c)
			if n < 0 {
				break
			}
			i += n
			b[i] = ' '
		}
	}
}

func appendEnvelope(dst []byte, m Message) ([]byte, error) {
	switch m := m.(type) {
	case *Request:
		if m == nil || !validRequestID(m.ID) {
			return nil, ErrEncode
		}
		dst = append(dst, versionMember...)
		dst = append(dst, `,"id":`...)
		dst = append(dst, m.ID.raw...)
		return appendCall(dst, m.Method, m.Params)
	case *Notification:
		if m == nil {
			return nil, ErrEncode
		}
		dst = append(dst, versionMember...)
		return appendCall(dst, m.Method, m.Params)
	case *Response:
		return appendResponse(dst, m)
	default:
		return nil, ErrEncode
	}
}

func appendCall(dst []byte, method string, params json.RawMessage) ([]byte, error) {
	if method == "" || !utf8.ValidString(method) {
		return nil, ErrEncode
	}
	dst = append(dst, `,"method":`...)
	dst = appendQuoted(dst, method)
	if params != nil {
		if !validRaw(params) {
			return nil, ErrEncode
		}
		if c := params[skipWS(params, 0)]; c != '{' && c != '[' {
			return nil, ErrEncode
		}
		dst = append(dst, `,"params":`...)
		dst = append(dst, params...)
	}
	return append(dst, '}'), nil
}

func appendResponse(dst []byte, r *Response) ([]byte, error) {
	if r == nil || (r.Result != nil) == (r.Error != nil) {
		return nil, ErrEncode
	}
	dst = append(dst, versionMember...)
	dst = append(dst, `,"id":`...)
	if r.Error != nil {
		switch {
		case r.ID.IsAbsent() || r.ID.IsNull():
			dst = append(dst, "null"...)
		case validRequestID(r.ID):
			dst = append(dst, r.ID.raw...)
		default:
			return nil, ErrEncode
		}
		e := r.Error
		if e.Data != nil && !validRaw(e.Data) {
			return nil, ErrEncode
		}
		dst = append(dst, `,"error":{"code":`...)
		dst = strconv.AppendInt(dst, int64(e.Code), 10)
		dst = append(dst, `,"message":`...)
		dst = appendQuoted(dst, e.Message)
		if e.Data != nil {
			dst = append(dst, `,"data":`...)
			dst = append(dst, e.Data...)
		}
		return append(dst, "}}"...), nil
	}
	if !validRequestID(r.ID) || !validRaw(r.Result) {
		return nil, ErrEncode
	}
	dst = append(dst, r.ID.raw...)
	dst = append(dst, `,"result":`...)
	dst = append(dst, r.Result...)
	return append(dst, '}'), nil
}

// validRequestID reports whether id is a string or integer token, as
// produced by Parse, StringID or IntID.
func validRequestID(id ID) bool {
	_, ok := parseID([]byte(id.raw), int(^uint(0)>>1))
	return ok
}

// validRaw reports whether v is one strict JSON value.
func validRaw(v []byte) bool {
	return validate(v, MaxDepthCeiling) == nil
}

// NewRequest returns a checked request. id must be a string or integer ID,
// method non-empty and params nil or a strict JSON object or array.
func NewRequest(id ID, method string, params json.RawMessage) (*Request, error) {
	r := &Request{ID: id, Method: method, Params: params}
	if _, err := Encode(r); err != nil {
		return nil, err
	}
	return r, nil
}

// NewNotification returns a checked notification.
func NewNotification(method string, params json.RawMessage) (*Notification, error) {
	n := &Notification{Method: method, Params: params}
	if _, err := Encode(n); err != nil {
		return nil, err
	}
	return n, nil
}

// NewResult returns a checked success response. id must be a string or
// integer ID and result a strict JSON value.
func NewResult(id ID, result json.RawMessage) (*Response, error) {
	r := &Response{ID: id, Result: result}
	if _, err := Encode(r); err != nil {
		return nil, err
	}
	return r, nil
}

// NewErrorResponse returns a checked error response. An absent id becomes
// null.
func NewErrorResponse(id ID, e *Error) (*Response, error) {
	if id.IsAbsent() {
		id = NullID()
	}
	r := &Response{ID: id, Error: e}
	if _, err := Encode(r); err != nil {
		return nil, err
	}
	return r, nil
}
