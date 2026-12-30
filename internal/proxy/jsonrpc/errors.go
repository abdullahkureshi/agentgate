// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import (
	"encoding/json"
	"strconv"
)

// Standard JSON-RPC 2.0 error codes.
const (
	// CodeParseError means the input is not strict, well-formed JSON.
	CodeParseError = -32700
	// CodeInvalidRequest means the JSON is not a valid JSON-RPC 2.0 message,
	// or the message is over the size limit, or it is a batch the gateway
	// does not accept.
	CodeInvalidRequest = -32600
	// CodeMethodNotFound is never produced by this package. Routing uses it
	// for methods the gateway does not forward.
	CodeMethodNotFound = -32601
	// CodeInvalidParams means the params do not match the method. The MCP
	// views in internal/mcp produce it.
	CodeInvalidParams = -32602
	// CodeInternalError means a gateway bug. Its message is always
	// "internal error".
	CodeInternalError = -32603
)

// Error is a JSON-RPC 2.0 error object.
//
// In an error the gateway creates, Message comes from a fixed template: never
// put request data, upstream text or secrets into it.
//
// In a response from Parse, Message and Data are the sender's own text and
// untrusted. Error returns that Message, so do not log such an error or wrap it
// into another one, and scan Message and Data like a tool result before they
// reach the model.
type Error struct {
	Code    int
	Message string
	// Data is the raw "data" member, or nil when absent.
	Data json.RawMessage
}

// Error returns the message, which is untrusted in a parsed response.
func (e *Error) Error() string { return e.Message }

// Is reports whether target is an *Error with the same code, so that
// errors.Is(err, ErrParse) matches every parse error.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t != nil && e != nil && t.Code == e.Code
}

// Sentinels for errors.Is. They match any *Error with the same code. Do not
// modify them and do not send them as responses; use the constructors.
var (
	ErrParse          = &Error{Code: CodeParseError, Message: "parse error"}
	ErrInvalidRequest = &Error{Code: CodeInvalidRequest, Message: "invalid request"}
	ErrMethodNotFound = &Error{Code: CodeMethodNotFound, Message: "method not found"}
	ErrInvalidParams  = &Error{Code: CodeInvalidParams, Message: "invalid params"}
	ErrInternal       = &Error{Code: CodeInternalError, Message: "internal error"}
)

// NewError returns an error object. message must be a fixed template with no
// input in it; data must be nil or valid JSON produced by the gateway.
func NewError(code int, message string, data json.RawMessage) *Error {
	return &Error{Code: code, Message: message, Data: data}
}

// InternalError returns a fresh -32603 error with the fixed message
// "internal error" and no details.
func InternalError() *Error {
	return &Error{Code: CodeInternalError, Message: "internal error"}
}

// MethodNotFound returns a fresh -32601 error with a fixed message.
func MethodNotFound() *Error {
	return &Error{Code: CodeMethodNotFound, Message: "method not found"}
}

// InvalidParams returns a -32602 error. message must be a fixed template
// with no input in it, for example `invalid params: "name" must be a string`.
func InvalidParams(message string) *Error {
	return &Error{Code: CodeInvalidParams, Message: message}
}

// Rejection is what Parse returns for input that is not a valid message. It
// carries the error object and the ID the error response must use: the
// request's own ID when the envelope had a valid one, null otherwise.
type Rejection struct {
	ID  ID
	Err *Error
}

// Error returns the error object's message.
func (r *Rejection) Error() string { return r.Err.Error() }

// Unwrap returns the error object, so errors.Is(err, ErrParse) works.
func (r *Rejection) Unwrap() error { return r.Err }

// Response returns the error response to send for this rejection.
func (r *Rejection) Response() *Response {
	id := r.ID
	if id.IsAbsent() {
		id = NullID()
	}
	return &Response{ID: id, Error: r.Err}
}

// The templates below are the only messages this package produces. Their
// only variables are decimal numbers.

func parseErr(msg string) *Error { return &Error{Code: CodeParseError, Message: msg} }

func errSyntax(off int) *Error {
	return parseErr("parse error: invalid JSON at byte offset " + strconv.Itoa(off))
}

func errEmpty() *Error { return parseErr("parse error: empty input") }

func errBOM() *Error { return parseErr("parse error: byte order mark is not allowed") }

func errTrailing(off int) *Error {
	return parseErr("parse error: trailing data at byte offset " + strconv.Itoa(off))
}

func errUTF8(off int) *Error {
	return parseErr("parse error: invalid UTF-8 at byte offset " + strconv.Itoa(off))
}

func errSurrogate(off int) *Error {
	return parseErr("parse error: unpaired UTF-16 surrogate at byte offset " + strconv.Itoa(off))
}

func errDuplicate(off int) *Error {
	return parseErr("parse error: duplicate object key at byte offset " + strconv.Itoa(off))
}

func errDepth(limit int) *Error {
	return parseErr("parse error: nesting depth exceeds " + strconv.Itoa(limit))
}

func invalidReq(msg string) *Error { return &Error{Code: CodeInvalidRequest, Message: msg} }

func errSize(limit int) *Error {
	return invalidReq("invalid request: message exceeds size limit of " + strconv.Itoa(limit) + " bytes")
}

// Fixed -32600 messages.
const (
	msgNotObject     = "invalid request: message must be a JSON object"
	msgTopLevel      = "invalid request: message must be a JSON object or array"
	msgEmptyBatch    = "invalid request: empty batch"
	msgBatchRejected = "invalid request: batch requests are not supported"
	msgVersion       = `invalid request: "jsonrpc" must be "2.0"`
	msgMethodMixed   = `invalid request: "method" must not appear with "result" or "error"`
	msgParams        = `invalid request: "params" must be an object or an array`
	msgID            = `invalid request: "id" must be a string or an integer`
	msgBothResult    = `invalid request: response must not have both "result" and "error"`
	msgNoResult      = `invalid request: response must have "result" or "error"`
	msgErrorObject   = `invalid request: "error" must be an object`
	msgErrorCode     = `invalid request: "error.code" must be an integer`
	msgErrorMessage  = `invalid request: "error.message" must be a string`
)

func errBatchTooLong(limit int) *Error {
	return invalidReq("invalid request: batch exceeds " + strconv.Itoa(limit) + " elements")
}

func errMethod(limit int) *Error {
	return invalidReq(`invalid request: "method" must be a non-empty string of at most ` + strconv.Itoa(limit) + " bytes")
}

// RejectBatch returns the single response the gateway sends for a batch it
// does not accept: -32600, id null, "batch requests are not supported".
func RejectBatch() *Response {
	return &Response{ID: NullID(), Error: invalidReq(msgBatchRejected)}
}

// RejectSize returns the response for a message of which the transport read only
// the start, because it is longer than limit: the same as from Parse.
func RejectSize(limit int) *Response {
	return &Response{ID: NullID(), Error: errSize(limit)}
}
