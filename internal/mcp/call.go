// SPDX-License-Identifier: Apache-2.0

package mcp

import "strconv"

// CallToolParams is a view of tools/call params.
type CallToolParams struct {
	obj             Object
	name            string
	arguments       []byte
	inputResponses  []byte
	requestState    string
	hasRequestState bool
	meta            Meta
}

// DecodeCallToolParams decodes tools/call params. name must be a non-empty
// string; arguments and inputResponses, when present, must be objects (null
// is rejected).
// The arguments are kept byte-exact for policy and detectors.
func DecodeCallToolParams(raw []byte) (*CallToolParams, error) {
	d, err := root(raw, false)
	if err != nil {
		return nil, err
	}
	p := &CallToolParams{obj: d.obj}
	p.name, _ = d.str("name", true, wantNonEmpty)
	if args, ok := d.get("arguments"); ok {
		if args[0] != '{' {
			d.fail("arguments", wantObject)
		}
		p.arguments = args
	}
	if irs, ok := d.object("inputResponses", false); ok {
		p.inputResponses = irs.Raw()
	}
	p.requestState, p.hasRequestState = d.str("requestState", false, wantString)
	d.known("task")
	p.meta = d.meta()
	if d.err != nil {
		return nil, d.err
	}
	return p, nil
}

// Name returns the tool name.
func (p *CallToolParams) Name() string { return p.name }

// Arguments returns the arguments object exactly as received, or nil when
// absent.
func (p *CallToolParams) Arguments() []byte { return p.arguments }

// HasArguments reports whether arguments was present.
func (p *CallToolParams) HasArguments() bool { return p.arguments != nil }

// InputResponses returns the raw inputResponses object of a retried multi
// round-trip request (2026-07-28), or nil. They are client content that
// detectors must scan.
func (p *CallToolParams) InputResponses() []byte { return p.inputResponses }

// RequestState returns the opaque requestState of a retried request.
func (p *CallToolParams) RequestState() (string, bool) {
	return p.requestState, p.hasRequestState
}

// Meta returns the _meta object.
func (p *CallToolParams) Meta() Meta { return p.meta }

// Object returns all members, including those without an accessor such as
// task.
func (p *CallToolParams) Object() Object { return p.obj }

// Raw returns the params exactly as received.
func (p *CallToolParams) Raw() []byte { return p.obj.Raw() }

// PeekResultType returns the resultType of any result, ResultComplete when
// absent, so the caller can pick DecodeCallToolResult or
// DecodeInputRequiredResult. A value MCP does not define is an error.
func PeekResultType(raw []byte) (ResultType, error) {
	d, err := root(raw, true)
	if err != nil {
		return "", err
	}
	rt := d.resultType()
	if d.err != nil {
		return "", d.err
	}
	return rt, nil
}

// CallToolResult is a view of a complete tools/call result.
type CallToolResult struct {
	obj        Object
	content    []ContentBlock
	structured []byte
	isError    bool
	resultType ResultType
	meta       Meta
}

// DecodeCallToolResult decodes a complete tools/call result: content (an
// array of content blocks, possibly empty) is required, isError must be a
// boolean when present and structuredContent may be any JSON value. A
// result whose resultType is not complete is an error here; see
// DecodeInputRequiredResult. So is a member of another type of result.
func DecodeCallToolResult(raw []byte) (*CallToolResult, error) {
	d, err := root(raw, true)
	if err != nil {
		return nil, err
	}
	r := &CallToolResult{obj: d.obj}
	r.resultType = d.resultType()
	d.requireComplete(r.resultType)
	if es, ok := d.array("content", true); ok {
		r.content = make([]ContentBlock, 0, len(es))
		for i, e := range es {
			key := "content[" + strconv.Itoa(i) + "]"
			obj, err := parseObject(e)
			if err != nil {
				d.fail(key, wantObject)
				break
			}
			c := d.child(key, obj)
			b := decodeContentBlock(c)
			d.adopt(c)
			if d.err != nil {
				break
			}
			r.content = append(r.content, b)
		}
	}
	r.structured, _ = d.get("structuredContent")
	if b := d.boolean("isError"); b != nil {
		r.isError = *b
	}
	r.meta = d.meta()
	d.rejectOtherResults(r.resultType, "content", "structuredContent", "isError")
	if d.err != nil {
		return nil, d.err
	}
	return r, nil
}

// Content returns the content blocks in order.
func (r *CallToolResult) Content() []ContentBlock {
	return append([]ContentBlock(nil), r.content...)
}

// StructuredContent returns the raw structuredContent value, or nil. It
// reaches the model, so detectors must scan it.
func (r *CallToolResult) StructuredContent() []byte { return r.structured }

// IsError reports whether the tool reported an execution error.
func (r *CallToolResult) IsError() bool { return r.isError }

// ResultType returns resultType (complete when absent).
func (r *CallToolResult) ResultType() ResultType { return r.resultType }

// Meta returns the _meta object.
func (r *CallToolResult) Meta() Meta { return r.meta }

// Object returns all members.
func (r *CallToolResult) Object() Object { return r.obj }

// Raw returns the result exactly as received.
func (r *CallToolResult) Raw() []byte { return r.obj.Raw() }

// ContentType is the kind of a content block.
type ContentType string

// Content block kinds. ContentUnknown is any other type: it is kept, and
// detectors must scan or deny it.
const (
	ContentText         ContentType = "text"
	ContentImage        ContentType = "image"
	ContentAudio        ContentType = "audio"
	ContentResourceLink ContentType = "resource_link"
	ContentResource     ContentType = "resource"
	ContentUnknown      ContentType = "unknown"
)

// ContentBlock is a view of one content block. Everything in it is untrusted.
//
// Detectors must scan every text that can reach the model, not only Text: a
// resource link carries Name, Title, Description and URI, an embedded resource
// also Blob and URI, and images and audio Data. A member that the block's type
// does not define (a text in an image block, any member of an unknown type) has
// no accessor and is only in Object and Raw.
type ContentBlock struct {
	obj            Object
	kind           ContentType
	typeName       string
	text           string
	data           string
	mimeType       string
	uri            string
	name           string
	title          string
	description    string
	resource       Object
	hasText        bool
	hasBlob        bool
	hasTitle       bool
	hasDescription bool
	blob           string
}

func decodeContentBlock(d *decoder) ContentBlock {
	b := ContentBlock{obj: d.obj}
	// The type decides which members are read below. A case variant of any
	// other one is still rejected, so a peer cannot see a text the view missed.
	d.known("text", "data", "mimeType", "uri", "name", "title", "description", "resource", "annotations", "icons", "size", "_meta")
	b.typeName, _ = d.str("type", true, wantString)
	switch ContentType(b.typeName) {
	case ContentText:
		b.kind = ContentText
		b.text, b.hasText = d.str("text", true, wantString)
	case ContentImage, ContentAudio:
		b.kind = ContentType(b.typeName)
		b.data, _ = d.str("data", true, wantString)
		b.mimeType, _ = d.str("mimeType", true, wantString)
	case ContentResourceLink:
		b.kind = ContentResourceLink
		b.uri, _ = d.str("uri", true, wantString)
		b.name, _ = d.str("name", true, wantString)
		b.title, b.hasTitle = d.str("title", false, wantString)
		b.description, b.hasDescription = d.str("description", false, wantString)
		b.mimeType, _ = d.str("mimeType", false, wantString)
	case ContentResource:
		b.kind = ContentResource
		if obj, ok := d.object("resource", true); ok {
			b.resource = obj
			c := d.child("resource", obj)
			c.known("_meta")
			b.uri, _ = c.str("uri", true, wantString)
			b.mimeType, _ = c.str("mimeType", false, wantString)
			b.text, b.hasText = c.str("text", false, wantString)
			b.blob, b.hasBlob = c.str("blob", false, wantString)
			if c.err == nil && b.hasText == b.hasBlob {
				c.fail("text", wantTextOrBlob)
			}
			d.adopt(c)
		}
	default:
		b.kind = ContentUnknown
	}
	if obj, ok := d.object("annotations", false); ok {
		c := d.child("annotations", obj)
		c.known("audience", "priority", "lastModified") // returned raw by Annotations
		d.adopt(c)
	}
	return b
}

// Type returns the block kind; ContentUnknown for an unrecognised type.
func (b ContentBlock) Type() ContentType { return b.kind }

// TypeName returns the type member exactly as received.
func (b ContentBlock) TypeName() string { return b.typeName }

// Text returns the text of a text block or of an embedded text resource.
func (b ContentBlock) Text() (string, bool) { return b.text, b.hasText }

// Data returns the base64 data of an image or audio block (not decoded).
func (b ContentBlock) Data() string { return b.data }

// Blob returns the base64 blob of an embedded binary resource.
func (b ContentBlock) Blob() (string, bool) { return b.blob, b.hasBlob }

// MimeType returns the MIME type, when the block has one.
func (b ContentBlock) MimeType() string { return b.mimeType }

// URI returns the URI of a resource link or an embedded resource (not
// resolved).
func (b ContentBlock) URI() string { return b.uri }

// Name returns the name of a resource link.
func (b ContentBlock) Name() string { return b.name }

// Title returns the display title of a resource link. It reaches the user or
// the model, so detectors must scan it.
func (b ContentBlock) Title() (string, bool) { return b.title, b.hasTitle }

// Description returns the description of a resource link. It reaches the
// model, so detectors must scan it.
func (b ContentBlock) Description() (string, bool) { return b.description, b.hasDescription }

// Resource returns the embedded resource object of a resource block.
func (b ContentBlock) Resource() Object { return b.resource }

// Annotations returns the raw annotations object, or nil.
func (b ContentBlock) Annotations() []byte {
	v, _ := b.obj.Get("annotations")
	return v
}

// Object returns all members.
func (b ContentBlock) Object() Object { return b.obj }

// Raw returns the block exactly as received.
func (b ContentBlock) Raw() []byte { return b.obj.Raw() }

// InputRequiredResult is a view of an interim multi round-trip result
// (resultType "input_required", 2026-07-28). Its input requests are
// server-initiated requests (elicitation, sampling and so on) whose content
// reaches the user or the model, so detectors must scan them.
type InputRequiredResult struct {
	obj             Object
	inputRequests   Object
	hasRequests     bool
	requestState    string
	hasRequestState bool
	meta            Meta
}

// DecodeInputRequiredResult decodes an input_required result. inputRequests
// must be an object when present, requestState a string, and at least one
// of them must be present. A member of another type of result, such as content,
// is an error: a legacy client ignores resultType and would show it.
func DecodeInputRequiredResult(raw []byte) (*InputRequiredResult, error) {
	d, err := root(raw, true)
	if err != nil {
		return nil, err
	}
	r := &InputRequiredResult{obj: d.obj}
	if d.resultType() != ResultInputRequired {
		d.fail("resultType", wantInputRequired)
	}
	r.inputRequests, r.hasRequests = d.object("inputRequests", false)
	r.requestState, r.hasRequestState = d.str("requestState", false, wantString)
	if !r.hasRequests && !r.hasRequestState {
		d.fail("inputRequests", wantPresent)
	}
	r.meta = d.meta()
	d.rejectOtherResults(ResultInputRequired, "inputRequests", "requestState")
	if d.err != nil {
		return nil, d.err
	}
	return r, nil
}

// InputRequests returns the inputRequests map: keys are server-assigned
// identifiers, values the raw request objects.
func (r *InputRequiredResult) InputRequests() (Object, bool) {
	return r.inputRequests, r.hasRequests
}

// RequestState returns the opaque requestState.
func (r *InputRequiredResult) RequestState() (string, bool) {
	return r.requestState, r.hasRequestState
}

// Meta returns the _meta object.
func (r *InputRequiredResult) Meta() Meta { return r.meta }

// Object returns all members.
func (r *InputRequiredResult) Object() Object { return r.obj }

// Raw returns the result exactly as received.
func (r *InputRequiredResult) Raw() []byte { return r.obj.Raw() }
