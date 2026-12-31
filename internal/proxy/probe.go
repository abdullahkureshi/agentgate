// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"slices"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// NewProbe builds the gateway's own server/discover request, which finds out the
// era of an MCP server (ADR-005, rule 3).
func NewProbe(id jsonrpc.ID, gatewayVersion string) (*jsonrpc.Request, error) {
	return jsonrpc.NewRequest(id, mcp.MethodServerDiscover, discoverParams(newestVersion(mcp.EraModern), gatewayVersion))
}

// ProbeResult reads the answer to the probe. A discover result and an error that
// only modern servers send mean modern, any other error means legacy. An answer
// that cannot be read says nothing: EraAmbiguous. versions holds the versions
// that the server named and AgentGate supports; it is empty unless the era is
// modern.
func ProbeResult(resp *jsonrpc.Response) (era mcp.Era, versions []string) {
	if resp == nil || (resp.Error == nil) == (resp.Result == nil) {
		return mcp.EraAmbiguous, nil
	}
	if resp.Error != nil {
		switch resp.Error.Code {
		case mcp.CodeUnsupportedProtocolVersion:
			versions, _ = namedVersions(resp.Error.Data)
			return mcp.EraModern, supported(versions)
		case mcp.CodeHeaderMismatch, mcp.CodeMissingRequiredClientCapability:
			return mcp.EraModern, nil
		default:
			return mcp.EraLegacy, nil
		}
	}
	r, err := mcp.DecodeDiscoverResult(resp.Result)
	if err != nil {
		return mcp.EraAmbiguous, nil
	}
	return mcp.EraModern, supported(r.SupportedVersions())
}

// supported drops the text that is no version AgentGate supports.
func supported(versions []string) []string {
	return slices.DeleteFunc(versions, func(v string) bool { return !mcp.AcceptsVersion(v, mcp.EraOf(v)) })
}
