// SPDX-License-Identifier: Apache-2.0

package mcp

import "bytes"

// Meta is the _meta object of a request's params or of a result. The
// reserved keys are type-checked when the view is decoded, so the accessors
// cannot fail. Other keys are kept unchanged and never interpreted.
type Meta struct {
	obj Object

	protocolVersion    string
	clientCapabilities Object
	clientInfo         Implementation
	serverInfo         Implementation
	logLevel           string
	traceparent        string
	tracestate         string
	baggage            string
	has                uint16
}

const (
	hasProtocolVersion uint16 = 1 << iota
	hasClientCapabilities
	hasClientInfo
	hasServerInfo
	hasLogLevel
	hasTraceparent
	hasTracestate
	hasBaggage
)

// Object returns all _meta members; it is empty when _meta is absent.
func (m Meta) Object() Object { return m.obj }

// Present reports whether the message had a _meta member.
func (m Meta) Present() bool { return m.obj.members != nil || m.obj.raw != nil }

// ProtocolVersion returns io.modelcontextprotocol/protocolVersion.
func (m Meta) ProtocolVersion() (string, bool) {
	return m.protocolVersion, m.has&hasProtocolVersion != 0
}

// ClientCapabilities returns io.modelcontextprotocol/clientCapabilities.
func (m Meta) ClientCapabilities() (Object, bool) {
	return m.clientCapabilities, m.has&hasClientCapabilities != 0
}

// ClientInfo returns io.modelcontextprotocol/clientInfo. It is
// self-reported by the client and must not drive security decisions.
func (m Meta) ClientInfo() (Implementation, bool) {
	return m.clientInfo, m.has&hasClientInfo != 0
}

// ServerInfo returns io.modelcontextprotocol/serverInfo from a result.
func (m Meta) ServerInfo() (Implementation, bool) {
	return m.serverInfo, m.has&hasServerInfo != 0
}

// LogLevel returns io.modelcontextprotocol/logLevel.
func (m Meta) LogLevel() (string, bool) { return m.logLevel, m.has&hasLogLevel != 0 }

// Traceparent returns the W3C traceparent key.
func (m Meta) Traceparent() (string, bool) { return m.traceparent, m.has&hasTraceparent != 0 }

// Tracestate returns the W3C tracestate key.
func (m Meta) Tracestate() (string, bool) { return m.tracestate, m.has&hasTracestate != 0 }

// Baggage returns the W3C baggage key.
func (m Meta) Baggage() (string, bool) { return m.baggage, m.has&hasBaggage != 0 }

// ProgressToken returns the raw progressToken, a string or an integer.
func (m Meta) ProgressToken() ([]byte, bool) { return m.obj.Get(MetaProgressToken) }

// SubscriptionID returns the raw io.modelcontextprotocol/subscriptionId, a
// string or an integer: the ID of the subscriptions/listen request.
func (m Meta) SubscriptionID() ([]byte, bool) { return m.obj.Get(MetaSubscriptionID) }

// meta decodes the optional _meta member of d and type-checks the reserved
// keys.
func (d *decoder) meta() Meta {
	obj, ok := d.object("_meta", false)
	if !ok {
		return Meta{}
	}
	c := d.child("_meta", obj)
	m := Meta{obj: obj}
	c.idToken(MetaProgressToken) // returned raw by the accessors
	c.idToken(MetaSubscriptionID)
	if v, ok := c.str(MetaProtocolVersion, false, wantVersion); ok {
		m.protocolVersion, m.has = v, m.has|hasProtocolVersion
	}
	if v, ok := c.object(MetaClientCapabilities, false); ok {
		m.clientCapabilities, m.has = v, m.has|hasClientCapabilities
	}
	if v, ok := c.implementation(MetaClientInfo, false); ok {
		m.clientInfo, m.has = v, m.has|hasClientInfo
	}
	if v, ok := c.implementation(MetaServerInfo, false); ok {
		m.serverInfo, m.has = v, m.has|hasServerInfo
	}
	for _, f := range []struct {
		key  string
		dst  *string
		flag uint16
	}{
		{MetaLogLevel, &m.logLevel, hasLogLevel},
		{MetaTraceparent, &m.traceparent, hasTraceparent},
		{MetaTracestate, &m.tracestate, hasTracestate},
		{MetaBaggage, &m.baggage, hasBaggage},
	} {
		if v, ok := c.str(f.key, false, wantString); ok {
			*f.dst, m.has = v, m.has|f.flag
		}
	}
	d.adopt(c)
	return m
}

// DecodeRequestMeta decodes only the _meta member of any request's params,
// for methods without a typed view. Absent params give an empty Meta.
func DecodeRequestMeta(params []byte) (Meta, error) {
	d, err := root(params, false)
	if err != nil {
		return Meta{}, err
	}
	m := d.meta()
	if d.err != nil {
		return Meta{}, d.err
	}
	return m, nil
}

// Classify returns the era of a request or notification: legacy for
// initialize, even with malformed params; modern when params._meta carries a
// protocol version string; ambiguous otherwise (including malformed params,
// which the views reject).
func Classify(method string, params []byte) Era {
	if method == MethodInitialize {
		return EraLegacy
	}
	// Fast path: without the literal key and without any escape sequence,
	// the key cannot be present. An escaped key ("...\/protocolVersion") must
	// still count, or Classify and ResolveProtocolVersion would disagree.
	if !bytes.Contains(params, []byte(MetaProtocolVersion)) && bytes.IndexByte(params, '\\') < 0 {
		return EraAmbiguous
	}
	m, err := DecodeRequestMeta(params)
	if err != nil {
		return EraAmbiguous
	}
	if _, ok := m.ProtocolVersion(); ok {
		return EraModern
	}
	return EraAmbiguous
}

// ResolveProtocolVersion returns the protocol version a request runs under,
// and its era:
//
//   - modern traffic: the version in params._meta;
//   - otherwise, when the connection negotiated a version in initialize
//     (negotiated is not empty): that version, legacy;
//   - initialize itself: the version the client requests, legacy;
//   - otherwise: "", EraAmbiguous.
//
// The version is not checked; pass it with the era to AcceptsVersion.
// A malformed _meta or initialize params gives a -32602 error and no version.
// The era always equals what Classify returns, except that a request without
// a version is legacy when the connection negotiated one: initialize is legacy
// even when its params are malformed.
func ResolveProtocolVersion(method string, params []byte, negotiated string) (string, Era, error) {
	if method != MethodInitialize {
		m, err := DecodeRequestMeta(params)
		if err != nil {
			return "", EraAmbiguous, err
		}
		if v, ok := m.ProtocolVersion(); ok {
			return v, EraModern, nil
		}
		if negotiated != "" {
			return negotiated, EraLegacy, nil
		}
		return "", EraAmbiguous, nil
	}
	p, err := DecodeInitializeParams(params)
	if err != nil {
		return "", EraLegacy, err
	}
	return p.ProtocolVersion(), EraLegacy, nil
}
