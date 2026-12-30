// SPDX-License-Identifier: Apache-2.0

package signature

import (
	"io/fs"
	"testing"

	"github.com/abdullahkureshi/agentgate/rules"
)

// examplesOf returns the sources of the embedded rules by ID. A Pack does not
// keep the examples.
func examplesOf(t testing.TB) map[string]ruleSource {
	t.Helper()
	out := make(map[string]ruleSource)
	files, err := fs.Glob(rules.Injection(), "*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if file == headerFile {
			continue
		}
		var f ruleFile
		if err := decodeFile(rules.Injection(), file, "ruleFile", &f); err != nil {
			t.Fatal(err)
		}
		for _, r := range f.Rules {
			out[r.ID] = r
		}
	}
	return out
}
