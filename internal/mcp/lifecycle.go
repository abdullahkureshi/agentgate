// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"slices"

	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// ResultType is the resultType member of a result. A legacy result without
// it is ResultComplete. MCP makes any value the receiver does not recognise
// invalid, so the decoders accept only the values below.
type ResultType string

// Known result types.
const (
	ResultComplete      ResultType = "complete"
	ResultInputRequired ResultType = "input_required"
)

// CacheScope is the cacheScope member of a cacheable result.
type CacheScope string

// Cache scopes.
const (
	CachePublic  CacheScope = "public"
	CachePrivate CacheScope = "private"
)

// resultType reads resultType; absent means complete, and an unknown value is
// an error.
func (d *decoder) resultType() ResultType {
	v, ok := d.str("resultType", false, wantNonEmpty)
	if !ok {
		return ResultComplete
	}
	rt := ResultType(v)
	if rt != ResultComplete && rt != ResultInputRequired {
		d.fail("resultType", wantResultType)
	}
	return rt
}

// resultMembers lists the members that the server results of the supported MCP
// revisions define, except resultType and _meta, which every result has, and
// those in commonMembers. The source is the JSON Schema of each revision.
var resultMembers = [...]string{
	"protocolVersion", "serverInfo", // initialize
	"supportedVersions",            // server/discover
	"capabilities", "instructions", // initialize and server/discover
	"tools", "prompts", "resources", "resourceTemplates", "nextCursor", // lists
	"ttlMs", "cacheScope", // cacheable results
	"content", "structuredContent", "isError", // tools/call
	"inputRequests", "requestState", // input_required
	"messages",                // prompts/get
	"contents",                // resources/read
	"completion",              // completion/complete
	"task", "tasks", "taskId", // tasks (2025-11-25)
	"toolResult", // tools/call of MCP 2024-10-07; some clients still read it
}

// commonMembers are the other members of prompts/get and of tasks. Their names
// are common words, which servers also add to their own results as extensions,
// for example "status" beside "content". They hold no content that a peer would
// use without one of the members above, so they are refused only in an
// input_required result, which no peer should take for anything else.
var commonMembers = [...]string{
	"description", "status", "statusMessage", "createdAt", "lastUpdatedAt", "ttl", "pollInterval",
}

// rejectOtherResults fails when the result holds a member, in any spelling,
// that belongs to another type of result. own lists the members of this type.
//
// Peers do not all pick the type of a result in the same way: a legacy client
// ignores resultType, and others go by the members they find. Without this
// check a server could send an input_required result with a content member that
// no view exposes and such a client shows to the model. Members that no
// result defines are extensions and stay legal, and so are commonMembers in a
// complete result.
func (d *decoder) rejectOtherResults(rt ResultType, own ...string) {
	foreign := resultMembers[:]
	if rt != ResultComplete {
		foreign = slices.Concat(foreign, commonMembers[:])
	}
	for _, key := range foreign {
		if slices.Contains(own, key) {
			continue
		}
		if _, ok := d.get(key); ok {
			d.fail(key, wantAbsent)
		}
	}
}

// requireComplete fails unless the result type is complete.
func (d *decoder) requireComplete(rt ResultType) {
	if rt != ResultComplete {
		d.fail("resultType", wantComplete)
	}
}

// cache holds the CacheableResult members ttlMs and cacheScope.
type cache struct {
	ttlMs    int64
	scope    CacheScope
	hasTTL   bool
	hasScope bool
}

// TTLMs returns ttlMs in milliseconds (floored), when present.
func (c cache) TTLMs() (int64, bool) { return c.ttlMs, c.hasTTL }

// CacheScope returns cacheScope, when present.
func (c cache) CacheScope() (CacheScope, bool) { return c.scope, c.hasScope }

func (d *decoder) cache(required bool) cache {
	var c cache
	c.ttlMs, c.hasTTL = d.nonNegative("ttlMs")
	if !c.hasTTL && required {
		d.fail("ttlMs", wantNonNegative)
	}
	if s, ok := d.str("cacheScope", required, wantCacheScope); ok {
		if s != string(CachePublic) && s != string(CachePrivate) {
			d.fail("cacheScope", wantCacheScope)
		} else {
			c.scope, c.hasScope = CacheScope(s), true
		}
	}
	return c
}

// capabilities holds a capabilities object with the tools capability
// checked.
type capabilities struct {
	obj              Object
	hasTools         bool
	toolsListChanged bool
}

// Capabilities returns the raw capabilities object.
func (c capabilities) Capabilities() Object { return c.obj }

// HasTools reports whether capabilities.tools is present.
func (c capabilities) HasTools() bool { return c.hasTools }

// ToolsListChanged reports whether capabilities.tools.listChanged is true.
func (c capabilities) ToolsListChanged() bool { return c.toolsListChanged }

func (d *decoder) serverCapabilities() capabilities {
	obj, ok := d.object("capabilities", true)
	if !ok {
		return capabilities{}
	}
	c := capabilities{obj: obj}
	cd := d.child("capabilities", obj)
	cd.known("completions", "experimental", "extensions", "logging", "prompts", "resources", "tasks")
	if tools, ok := cd.object("tools", false); ok {
		c.hasTools = true
		td := cd.child("tools", tools)
		if lc := td.boolean("listChanged"); lc != nil {
			c.toolsListChanged = *lc
		}
		cd.adopt(td)
	}
	d.adopt(cd)
	return c
}

// InitializeParams is a view of legacy initialize params.
type InitializeParams struct {
	obj          Object
	version      string
	capabilities Object
	clientInfo   Implementation
	meta         Meta
}

// DecodeInitializeParams decodes initialize params. protocolVersion (a
// non-empty string of at most 64 bytes), capabilities (an object) and
// clientInfo (an object with name and version strings) are required.
func DecodeInitializeParams(raw []byte) (*InitializeParams, error) {
	d, err := root(raw, false)
	if err != nil {
		return nil, err
	}
	p := &InitializeParams{obj: d.obj}
	p.version, _ = d.str("protocolVersion", true, wantVersion)
	p.capabilities, _ = d.object("capabilities", true)
	p.clientInfo, _ = d.implementation("clientInfo", true)
	p.meta = d.meta()
	if d.err != nil {
		return nil, d.err
	}
	return p, nil
}

// ProtocolVersion returns the version the client requests.
func (p *InitializeParams) ProtocolVersion() string { return p.version }

// Capabilities returns the client capabilities object.
func (p *InitializeParams) Capabilities() Object { return p.capabilities }

// ClientInfo returns the self-reported client identity.
func (p *InitializeParams) ClientInfo() Implementation { return p.clientInfo }

// Meta returns the _meta object.
func (p *InitializeParams) Meta() Meta { return p.meta }

// Object returns all members.
func (p *InitializeParams) Object() Object { return p.obj }

// Raw returns the params exactly as received.
func (p *InitializeParams) Raw() []byte { return p.obj.Raw() }

// InitializeResult is a view of a legacy initialize result.
type InitializeResult struct {
	capabilities
	obj             Object
	version         string
	serverInfo      Implementation
	instructions    string
	hasInstructions bool
	resultType      ResultType
	meta            Meta
}

// DecodeInitializeResult decodes an initialize result: protocolVersion,
// capabilities and serverInfo are required.
func DecodeInitializeResult(raw []byte) (*InitializeResult, error) {
	d, err := root(raw, true)
	if err != nil {
		return nil, err
	}
	r := &InitializeResult{obj: d.obj}
	r.resultType = d.resultType()
	d.requireComplete(r.resultType)
	r.version, _ = d.str("protocolVersion", true, wantVersion)
	r.capabilities = d.serverCapabilities()
	r.serverInfo, _ = d.implementation("serverInfo", true)
	r.instructions, r.hasInstructions = d.str("instructions", false, wantString)
	r.meta = d.meta()
	d.rejectOtherResults(r.resultType, "protocolVersion", "capabilities", "serverInfo", "instructions")
	if d.err != nil {
		return nil, d.err
	}
	return r, nil
}

// ProtocolVersion returns the version the server selected.
func (r *InitializeResult) ProtocolVersion() string { return r.version }

// ServerInfo returns the server identity.
func (r *InitializeResult) ServerInfo() Implementation { return r.serverInfo }

// Instructions returns the server's instructions. They reach the model, so
// detectors must scan them.
func (r *InitializeResult) Instructions() (string, bool) {
	return r.instructions, r.hasInstructions
}

// ResultType returns resultType (complete when absent).
func (r *InitializeResult) ResultType() ResultType { return r.resultType }

// Meta returns the _meta object.
func (r *InitializeResult) Meta() Meta { return r.meta }

// Object returns all members.
func (r *InitializeResult) Object() Object { return r.obj }

// Raw returns the result exactly as received.
func (r *InitializeResult) Raw() []byte { return r.obj.Raw() }

// DiscoverParams is a view of server/discover params, which carry only
// _meta.
type DiscoverParams struct {
	obj  Object
	meta Meta
}

// DecodeDiscoverParams decodes server/discover params.
func DecodeDiscoverParams(raw []byte) (*DiscoverParams, error) {
	d, err := root(raw, false)
	if err != nil {
		return nil, err
	}
	p := &DiscoverParams{obj: d.obj, meta: d.meta()}
	if d.err != nil {
		return nil, d.err
	}
	return p, nil
}

// Meta returns the _meta object.
func (p *DiscoverParams) Meta() Meta { return p.meta }

// Object returns all members.
func (p *DiscoverParams) Object() Object { return p.obj }

// Raw returns the params exactly as received.
func (p *DiscoverParams) Raw() []byte { return p.obj.Raw() }

// DiscoverResult is a view of a server/discover result (2026-07-28).
type DiscoverResult struct {
	capabilities
	cache
	obj             Object
	versions        []string
	instructions    string
	hasInstructions bool
	resultType      ResultType
	meta            Meta
}

// DecodeDiscoverResult decodes a server/discover result: supportedVersions
// (an array of strings), capabilities, ttlMs and cacheScope are required.
// The server identity is in _meta (Meta().ServerInfo()).
func DecodeDiscoverResult(raw []byte) (*DiscoverResult, error) {
	d, err := root(raw, true)
	if err != nil {
		return nil, err
	}
	r := &DiscoverResult{obj: d.obj}
	r.resultType = d.resultType()
	d.requireComplete(r.resultType)
	if es, ok := d.array("supportedVersions", true); ok {
		r.versions = make([]string, 0, len(es))
		for _, e := range es {
			s, ok := jsonrpc.UnquoteString(e)
			if !ok {
				d.fail("supportedVersions", wantStringArray)
				break
			}
			r.versions = append(r.versions, s)
		}
	}
	r.capabilities = d.serverCapabilities()
	r.cache = d.cache(true)
	r.instructions, r.hasInstructions = d.str("instructions", false, wantString)
	r.meta = d.meta()
	d.rejectOtherResults(r.resultType, "supportedVersions", "capabilities", "instructions", "ttlMs", "cacheScope")
	if d.err != nil {
		return nil, d.err
	}
	return r, nil
}

// SupportedVersions returns the versions the server supports, in its order.
func (r *DiscoverResult) SupportedVersions() []string {
	return append([]string(nil), r.versions...)
}

// Instructions returns the server's instructions. They reach the model, so
// detectors must scan them.
func (r *DiscoverResult) Instructions() (string, bool) {
	return r.instructions, r.hasInstructions
}

// ResultType returns resultType (complete when absent).
func (r *DiscoverResult) ResultType() ResultType { return r.resultType }

// Meta returns the _meta object, which carries serverInfo.
func (r *DiscoverResult) Meta() Meta { return r.meta }

// Object returns all members.
func (r *DiscoverResult) Object() Object { return r.obj }

// Raw returns the result exactly as received.
func (r *DiscoverResult) Raw() []byte { return r.obj.Raw() }
