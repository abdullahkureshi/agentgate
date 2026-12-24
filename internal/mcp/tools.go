// SPDX-License-Identifier: Apache-2.0

package mcp

import "strconv"

// ListToolsParams is a view of tools/list params.
type ListToolsParams struct {
	obj       Object
	cursor    string
	hasCursor bool
	meta      Meta
}

// DecodeListToolsParams decodes tools/list params. cursor is optional and
// must be a string; it is opaque and never parsed.
func DecodeListToolsParams(raw []byte) (*ListToolsParams, error) {
	d, err := root(raw, false)
	if err != nil {
		return nil, err
	}
	p := &ListToolsParams{obj: d.obj}
	p.cursor, p.hasCursor = d.str("cursor", false, wantString)
	p.meta = d.meta()
	if d.err != nil {
		return nil, d.err
	}
	return p, nil
}

// Cursor returns the opaque pagination cursor.
func (p *ListToolsParams) Cursor() (string, bool) { return p.cursor, p.hasCursor }

// Meta returns the _meta object.
func (p *ListToolsParams) Meta() Meta { return p.meta }

// Object returns all members.
func (p *ListToolsParams) Object() Object { return p.obj }

// Raw returns the params exactly as received.
func (p *ListToolsParams) Raw() []byte { return p.obj.Raw() }

// ListToolsResult is a view of a tools/list result.
type ListToolsResult struct {
	cache
	obj           Object
	tools         []Tool
	nextCursor    string
	hasNextCursor bool
	resultType    ResultType
	meta          Meta
}

// DecodeListToolsResult decodes a tools/list result. tools (an array of
// tool objects) is required. ttlMs and cacheScope are checked when present:
// 2026-07-28 servers send them, legacy servers do not.
func DecodeListToolsResult(raw []byte) (*ListToolsResult, error) {
	d, err := root(raw, true)
	if err != nil {
		return nil, err
	}
	r := &ListToolsResult{obj: d.obj}
	r.resultType = d.resultType()
	d.requireComplete(r.resultType)
	if es, ok := d.array("tools", true); ok {
		r.tools = make([]Tool, 0, len(es))
		for i, e := range es {
			key := "tools[" + strconv.Itoa(i) + "]"
			obj, err := parseObject(e)
			if err != nil {
				d.fail(key, wantObject)
				break
			}
			c := d.child(key, obj)
			t := decodeTool(c)
			d.adopt(c)
			if d.err != nil {
				break
			}
			r.tools = append(r.tools, t)
		}
	}
	r.nextCursor, r.hasNextCursor = d.str("nextCursor", false, wantString)
	r.cache = d.cache(false)
	r.meta = d.meta()
	d.rejectOtherResults(r.resultType, "tools", "nextCursor", "ttlMs", "cacheScope")
	if d.err != nil {
		return nil, d.err
	}
	return r, nil
}

// Tools returns the tool definitions in order.
func (r *ListToolsResult) Tools() []Tool { return append([]Tool(nil), r.tools...) }

// NextCursor returns the opaque cursor of the next page.
func (r *ListToolsResult) NextCursor() (string, bool) { return r.nextCursor, r.hasNextCursor }

// ResultType returns resultType (complete when absent).
func (r *ListToolsResult) ResultType() ResultType { return r.resultType }

// Meta returns the _meta object.
func (r *ListToolsResult) Meta() Meta { return r.meta }

// Object returns all members.
func (r *ListToolsResult) Object() Object { return r.obj }

// Raw returns the result exactly as received.
func (r *ListToolsResult) Raw() []byte { return r.obj.Raw() }

// Tool is a view of one tool definition. Its name, description and
// annotations come from the upstream server and are untrusted: the name
// format (SEP-986) and the input schema are checked by later stages.
type Tool struct {
	obj            Object
	name           string
	title          string
	description    string
	hasTitle       bool
	hasDescription bool
	inputSchema    []byte
	outputSchema   []byte
	annotations    *ToolAnnotations
	meta           Meta
}

// ToolAnnotations are a tool's behaviour hints. They are untrusted. A nil
// hint was absent.
type ToolAnnotations struct {
	Title           string
	HasTitle        bool
	ReadOnlyHint    *bool
	DestructiveHint *bool
	IdempotentHint  *bool
	OpenWorldHint   *bool
	obj             Object
}

// Object returns the annotation members.
func (a *ToolAnnotations) Object() Object { return a.obj }

func decodeTool(d *decoder) Tool {
	t := Tool{obj: d.obj}
	d.known("icons", "execution")
	t.name, _ = d.str("name", true, wantNonEmpty)
	t.title, t.hasTitle = d.str("title", false, wantString)
	t.description, t.hasDescription = d.str("description", false, wantString)
	if s, ok := d.object("inputSchema", true); ok {
		t.inputSchema = s.Raw()
	}
	if s, ok := d.object("outputSchema", false); ok {
		t.outputSchema = s.Raw()
	}
	if obj, ok := d.object("annotations", false); ok {
		c := d.child("annotations", obj)
		a := &ToolAnnotations{obj: obj}
		a.Title, a.HasTitle = c.str("title", false, wantString)
		a.ReadOnlyHint = c.boolean("readOnlyHint")
		a.DestructiveHint = c.boolean("destructiveHint")
		a.IdempotentHint = c.boolean("idempotentHint")
		a.OpenWorldHint = c.boolean("openWorldHint")
		d.adopt(c)
		t.annotations = a
	}
	t.meta = d.meta()
	return t
}

// Name returns the tool name.
func (t Tool) Name() string { return t.name }

// Title returns the display title.
func (t Tool) Title() (string, bool) { return t.title, t.hasTitle }

// Description returns the description. It reaches the model, so detectors
// must scan it.
func (t Tool) Description() (string, bool) { return t.description, t.hasDescription }

// InputSchema returns the raw inputSchema object.
func (t Tool) InputSchema() []byte { return t.inputSchema }

// OutputSchema returns the raw outputSchema object, or nil when absent.
func (t Tool) OutputSchema() []byte { return t.outputSchema }

// Annotations returns the annotations, or nil when absent.
func (t Tool) Annotations() *ToolAnnotations { return t.annotations }

// Meta returns the tool's _meta object.
func (t Tool) Meta() Meta { return t.meta }

// Object returns all members, including those without an accessor such as
// icons and execution.
func (t Tool) Object() Object { return t.obj }

// Raw returns the tool definition exactly as received.
func (t Tool) Raw() []byte { return t.obj.Raw() }
