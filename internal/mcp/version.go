// SPDX-License-Identifier: Apache-2.0

package mcp

// Era is the protocol era of a message or a version.
type Era int

// Eras.
const (
	// EraAmbiguous means the message alone does not say which era it
	// belongs to: no initialize, no _meta protocol version, and no version
	// negotiated on the connection. Later stages decide what to do.
	EraAmbiguous Era = iota
	// EraLegacy is the initialize-handshake era (2025-06-18, 2025-11-25 and
	// the older, unsupported revisions).
	EraLegacy
	// EraModern is the stateless era that starts with 2026-07-28.
	EraModern
)

// String returns the era's name.
func (e Era) String() string {
	switch e {
	case EraLegacy:
		return "legacy"
	case EraModern:
		return "modern"
	default:
		return "ambiguous"
	}
}

// VersionInfo describes one MCP revision.
type VersionInfo struct {
	// Version is the revision identifier, for example "2026-07-28".
	Version string
	// Era is the revision's protocol era.
	Era Era
	// Supported reports whether AgentGate accepts this revision, in messages
	// of its own era only; see AcceptsVersion.
	Supported bool
	// BatchAllowed reports whether AgentGate accepts JSON-RPC batches under
	// this revision. It is false for every revision: batching was removed
	// in 2025-06-18, and the older revisions that had it are not supported.
	BatchAllowed bool
}

// MaxVersionBytes is the longest accepted protocol version string. The
// YYYY-MM-DD format is not enforced, so a future revision parses and is
// reported as unsupported.
const MaxVersionBytes = 64

// versions is the version table, newest first. Sources and the decision are
// in docs/DECISIONS.md.
var versions = [...]VersionInfo{
	{Version: "2026-07-28", Era: EraModern, Supported: true},
	{Version: "2025-11-25", Era: EraLegacy, Supported: true},
	{Version: "2025-06-18", Era: EraLegacy, Supported: true},
	{Version: "2025-03-26", Era: EraLegacy},
	{Version: "2024-11-05", Era: EraLegacy},
}

// Versions returns a copy of the version table, newest first.
func Versions() []VersionInfo {
	out := make([]VersionInfo, len(versions))
	copy(out, versions[:])
	return out
}

// SupportedVersions returns the supported revisions, newest first.
func SupportedVersions() []string {
	var out []string
	for _, v := range versions {
		if v.Supported {
			out = append(out, v.Version)
		}
	}
	return out
}

// LatestVersion returns the newest supported revision.
func LatestVersion() string { return SupportedVersions()[0] }

// AcceptsVersion reports whether a message of the given era may run under
// version v: v must be a supported revision of that same era. Pass the version
// and era that ResolveProtocolVersion returned.
//
// It is the only version check on purpose. A supported version alone proves
// nothing: _meta can name 2025-06-18, and initialize can request 2026-07-28,
// and each would then be handled under the rules of the wrong era. An
// ambiguous era is never accepted.
func AcceptsVersion(v string, era Era) bool {
	info, ok := lookup(v)
	return ok && info.Supported && info.Era == era
}

// BatchAllowed reports whether batches are accepted under revision v. It is
// false for every revision, known or not.
func BatchAllowed(v string) bool {
	info, ok := lookup(v)
	return ok && info.BatchAllowed
}

// EraOf returns the era of a known revision, and EraAmbiguous for an
// unknown one.
func EraOf(v string) Era {
	if info, ok := lookup(v); ok {
		return info.Era
	}
	return EraAmbiguous
}

func lookup(v string) (VersionInfo, bool) {
	for _, info := range versions {
		if info.Version == v {
			return info, true
		}
	}
	return VersionInfo{}, false
}
