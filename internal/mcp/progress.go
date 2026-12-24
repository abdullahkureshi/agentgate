// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"

	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// Limits for the members of notifications/progress.
const (
	maxProgressTokenBytes  = 256
	maxProgressNumberBytes = 64
)

const (
	wantToken  = "a string or an integer of at most 256 bytes"
	wantNumber = "a number of at most 64 bytes"
)

// ProgressParams are the members of notifications/progress that hold no free
// text, as raw JSON tokens. Total is nil when absent.
type ProgressParams struct{ Token, Progress, Total json.RawMessage }

// DecodeProgressParams decodes notifications/progress params: progressToken
// and progress are required, total is optional. The message member and all
// others are left out, because they are text of the MCP server that nothing
// inspects.
func DecodeProgressParams(raw []byte) (ProgressParams, error) {
	d, err := root(raw, false)
	if err != nil {
		return ProgressParams{}, err
	}
	var p ProgressParams
	if v, _ := d.get(MetaProgressToken); jsonrpc.ValidIDToken(v) && len(v) <= maxProgressTokenBytes {
		p.Token = v
	} else {
		d.fail(MetaProgressToken, wantToken)
	}
	p.Progress = d.number("progress", true)
	p.Total = d.number("total", false)
	d.known("message", "_meta")
	if d.err != nil {
		return ProgressParams{}, d.err
	}
	return p, nil
}

// number returns the token of a JSON number, nil when it is absent.
func (d *decoder) number(key string, required bool) json.RawMessage {
	v, ok := d.get(key)
	if !ok && !required {
		return nil
	}
	if !ok || len(v) > maxProgressNumberBytes || v[0] != '-' && (v[0] < '0' || v[0] > '9') {
		d.fail(key, wantNumber)
		return nil
	}
	return v
}
