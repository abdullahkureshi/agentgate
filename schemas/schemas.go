// SPDX-License-Identifier: Apache-2.0

// Package schemas embeds the JSON Schemas published in this directory, so
// the binary validates against exactly the files that users and editors see.
package schemas

import _ "embed"

//go:embed gateway.schema.json
var gateway []byte

//go:embed injection-rules.schema.json
var injectionRules []byte

const (
	// GatewayURL is the $id of the gateway.yaml schema.
	GatewayURL = "https://raw.githubusercontent.com/abdullahkureshi/agentgate/main/schemas/gateway.schema.json"
	// InjectionRulesURL is the $id of the schema of rules/injection.
	InjectionRulesURL = "https://raw.githubusercontent.com/abdullahkureshi/agentgate/main/schemas/injection-rules.schema.json"
)

// Gateway returns a copy of the gateway.yaml JSON Schema (draft 2020-12).
func Gateway() []byte {
	return append([]byte(nil), gateway...)
}

// InjectionRules returns a copy of the JSON Schema of the files in
// rules/injection (draft 2020-12). The definitions header and ruleFile describe
// pack.yaml and the other files.
func InjectionRules() []byte {
	return append([]byte(nil), injectionRules...)
}
