// SPDX-License-Identifier: Apache-2.0

// Package schemas embeds the JSON Schemas published in this directory, so
// the binary validates against exactly the files that users and editors see.
package schemas

import _ "embed"

//go:embed gateway.schema.json
var gateway []byte

// GatewayURL is the $id of the gateway.yaml schema.
const GatewayURL = "https://raw.githubusercontent.com/abdullahkureshi/agentgate/main/schemas/gateway.schema.json"

// Gateway returns a copy of the gateway.yaml JSON Schema (draft 2020-12).
func Gateway() []byte {
	return append([]byte(nil), gateway...)
}
