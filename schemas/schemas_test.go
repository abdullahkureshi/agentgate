// SPDX-License-Identifier: Apache-2.0

package schemas

import (
	"encoding/json"
	"testing"
)

var all = map[string]struct {
	get func() []byte
	id  string
}{
	"gateway.schema.json":         {Gateway, GatewayURL},
	"injection-rules.schema.json": {InjectionRules, InjectionRulesURL},
}

func TestSchemas(t *testing.T) {
	for file, tt := range all {
		var doc struct {
			Schema string `json:"$schema"`
			ID     string `json:"$id"`
		}
		if err := json.Unmarshal(tt.get(), &doc); err != nil {
			t.Fatalf("%s is not valid JSON: %v", file, err)
		}
		if doc.Schema != "https://json-schema.org/draft/2020-12/schema" {
			t.Errorf("%s: $schema = %q, want draft 2020-12", file, doc.Schema)
		}
		if doc.ID != tt.id {
			t.Errorf("%s: $id = %q, want %q", file, doc.ID, tt.id)
		}
	}
}

func TestSchemasReturnCopies(t *testing.T) {
	for file, tt := range all {
		b := tt.get()
		b[0] = 'x'
		if tt.get()[0] == 'x' {
			t.Errorf("%s: got the embedded slice, not a copy", file)
		}
	}
}
