// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// Kind is the kind of a message.
type Kind int

// Message kinds.
const (
	KindRequest Kind = iota + 1
	KindNotification
	KindResponse
)

// String returns the kind's name.
func (k Kind) String() string {
	switch k {
	case KindRequest:
		return "request"
	case KindNotification:
		return "notification"
	case KindResponse:
		return "response"
	default:
		return "unknown"
	}
}

// Message is a *Request, a *Notification or a *Response.
type Message interface {
	Kind() Kind
	isMessage()
}

// Request is a call that expects a response.
type Request struct {
	// ID is a string or an integer, never null or absent.
	ID     ID
	Method string
	// Params is the raw "params" value (an object or an array) exactly as
	// received, or nil when absent.
	Params json.RawMessage
}

// Notification is a call without an "id" member. It never gets a response.
type Notification struct {
	Method string
	// Params is the raw "params" value exactly as received, or nil.
	Params json.RawMessage
}

// Response is the answer to a request. Exactly one of Result and Error is
// set. ID is null only together with Error.
type Response struct {
	ID ID
	// Result is the raw "result" value exactly as received.
	Result json.RawMessage
	// Error of a parsed response holds the sender's own text; see Error.
	Error *Error
}

// Kind returns KindRequest.
func (*Request) Kind() Kind { return KindRequest }

// Kind returns KindNotification.
func (*Notification) Kind() Kind { return KindNotification }

// Kind returns KindResponse.
func (*Response) Kind() Kind { return KindResponse }

func (*Request) isMessage()      {}
func (*Notification) isMessage() {}
func (*Response) isMessage()     {}

// Batch is a parsed JSON-RPC 2.0 batch, in input order.
type Batch struct {
	Elements []BatchElement
}

// BatchElement is one batch element: either a valid Message or the
// Rejection for an invalid element.
type BatchElement struct {
	Message   Message
	Rejection *Rejection
}

// Parsed is the result of a successful Parse: either one Message or a Batch.
type Parsed struct {
	Message Message
	Batch   *Batch
}

// IsBatch reports whether the input was a batch.
func (p Parsed) IsBatch() bool { return p.Batch != nil }

// Parse parses one JSON-RPC 2.0 message or batch. On failure the error is a
// *Rejection whose response the caller can send.
//
// Checks run in this order and the first failure wins: size (-32600), strict
// JSON (-32700), top-level shape (-32600), envelope (-32600). Parse copies b,
// so the caller may reuse it afterwards. Invalid limits give a -32603
// rejection (fail closed).
func Parse(b []byte, lim Limits) (Parsed, error) {
	lim, err := lim.withDefaults()
	if err != nil {
		return Parsed{}, &Rejection{ID: NullID(), Err: InternalError()}
	}
	return parse(b, lim, true)
}

func parse(b []byte, lim Limits, copyInput bool) (Parsed, error) {
	if len(b) > lim.MaxMessageBytes {
		return Parsed{}, &Rejection{ID: NullID(), Err: errSize(lim.MaxMessageBytes)}
	}
	if e := validate(b, lim.MaxDepth); e != nil {
		return Parsed{}, &Rejection{ID: NullID(), Err: e}
	}
	if copyInput {
		b = bytes.Clone(b)
	}
	i := skipWS(b, 0)
	switch b[i] {
	case '{':
		m, rej := parseEnvelope(b, i, lim)
		if rej != nil {
			return Parsed{}, rej
		}
		return Parsed{Message: m}, nil
	case '[':
		elems := splitArray(b, i, lim.MaxBatchElements)
		if len(elems) == 0 {
			return Parsed{}, &Rejection{ID: NullID(), Err: invalidReq(msgEmptyBatch)}
		}
		if len(elems) > lim.MaxBatchElements {
			return Parsed{}, &Rejection{ID: NullID(), Err: errBatchTooLong(lim.MaxBatchElements)}
		}
		batch := &Batch{Elements: make([]BatchElement, len(elems))}
		for n, e := range elems {
			if e[0] != '{' {
				batch.Elements[n].Rejection = &Rejection{ID: NullID(), Err: invalidReq(msgNotObject)}
				continue
			}
			m, rej := parseEnvelope(e, 0, lim)
			batch.Elements[n] = BatchElement{Message: m, Rejection: rej}
		}
		return Parsed{Batch: batch}, nil
	default:
		return Parsed{}, &Rejection{ID: NullID(), Err: invalidReq(msgTopLevel)}
	}
}

// envelope holds the recognised members of a message object.
type envelope struct {
	jsonrpc, id, method, params, result, err []byte
}

// parseEnvelope builds a Message from the validated object at b[i]. Member
// names are matched case-sensitively; unknown members are ignored.
func parseEnvelope(b []byte, i int, lim Limits) (Message, *Rejection) {
	var env envelope
	for _, m := range splitObject(b, i) {
		switch m.Key {
		case "jsonrpc":
			env.jsonrpc = m.Value
		case "id":
			env.id = m.Value
		case "method":
			env.method = m.Value
		case "params":
			env.params = m.Value
		case "result":
			env.result = m.Value
		case "error":
			env.err = m.Value
		}
	}

	id, idValid := ID{}, false
	if env.id != nil {
		id, idValid = parseID(env.id, lim.MaxIDBytes)
	}
	rejID := NullID()
	if idValid {
		rejID = id
	}
	reject := func(e *Error) (Message, *Rejection) {
		return nil, &Rejection{ID: rejID, Err: e}
	}

	if v, ok := unquoteValue(env.jsonrpc); !ok || v != "2.0" {
		return reject(invalidReq(msgVersion))
	}

	if env.method != nil {
		if env.result != nil || env.err != nil {
			return reject(invalidReq(msgMethodMixed))
		}
		method, ok := unquoteValue(env.method)
		if !ok || method == "" || len(method) > lim.MaxMethodBytes {
			return reject(errMethod(lim.MaxMethodBytes))
		}
		if env.params != nil && env.params[0] != '{' && env.params[0] != '[' {
			return reject(invalidReq(msgParams))
		}
		if env.id == nil {
			return &Notification{Method: method, Params: env.params}, nil
		}
		if !idValid {
			return reject(invalidReq(msgID))
		}
		return &Request{ID: id, Method: method, Params: env.params}, nil
	}

	switch {
	case env.result != nil && env.err != nil:
		return reject(invalidReq(msgBothResult))
	case env.result == nil && env.err == nil:
		return reject(invalidReq(msgNoResult))
	case env.err != nil:
		switch {
		case env.id == nil || string(env.id) == "null":
			id = NullID()
		case !idValid:
			return reject(invalidReq(msgID))
		}
		e, msg := parseErrorObject(env.err)
		if e == nil {
			return reject(invalidReq(msg))
		}
		return &Response{ID: id, Error: e}, nil
	default:
		if !idValid {
			return reject(invalidReq(msgID))
		}
		return &Response{ID: id, Result: env.result}, nil
	}
}

// parseErrorObject decodes a validated "error" value. Members other than
// code, message and data are ignored. On failure it returns the fixed
// message to report.
func parseErrorObject(v []byte) (*Error, string) {
	if v[0] != '{' {
		return nil, msgErrorObject
	}
	var code, message, data []byte
	for _, m := range splitObject(v, 0) {
		switch m.Key {
		case "code":
			code = m.Value
		case "message":
			message = m.Value
		case "data":
			data = m.Value
		}
	}
	if code == nil || !isIntegerToken(code) {
		return nil, msgErrorCode
	}
	n, err := strconv.ParseInt(string(code), 10, 64)
	if err != nil || int64(int(n)) != n {
		return nil, msgErrorCode
	}
	msg, ok := unquoteValue(message)
	if !ok {
		return nil, msgErrorMessage
	}
	return &Error{Code: int(n), Message: msg, Data: data}, ""
}

// unquoteValue decodes a validated value that must be a string.
func unquoteValue(v []byte) (string, bool) {
	if len(v) == 0 || v[0] != '"' {
		return "", false
	}
	return unquote(v)
}
