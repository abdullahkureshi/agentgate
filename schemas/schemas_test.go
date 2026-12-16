// SPDX-License-Identifier: Apache-2.0

package schemas

import (
	"encoding/json"
	"testing"
)

func TestGatewaySchema(t *testing.T) {
	var doc struct {
		Schema string `json:"$schema"`
		ID     string `json:"$id"`
	}
	if err := json.Unmarshal(Gateway(), &doc); err != nil {
		t.Fatalf("gateway.schema.json is not valid JSON: %v", err)
	}
	if doc.Schema != "https://json-schema.org/draft/2020-12/schema" {
		t.Errorf("$schema = %q, want draft 2020-12", doc.Schema)
	}
	if doc.ID != GatewayURL {
		t.Errorf("$id = %q, want %q", doc.ID, GatewayURL)
	}
}

func TestGatewayReturnsCopy(t *testing.T) {
	b := Gateway()
	b[0] = 'x'
	if Gateway()[0] == 'x' {
		t.Error("Gateway returned the embedded slice, not a copy")
	}
}
