// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"go/build"
	"slices"
	"strings"
	"testing"
)

// TestImports enforces the layering in docs/ARCHITECTURE.md: no
// stage package and no third-party module.
func TestImports(t *testing.T) {
	const module = "github.com/abdullahkureshi/agentgate/internal/"
	allowed := []string{module + "pipeline", module + "proxy/jsonrpc", module + "proxy/relay"}
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.Imports) == 0 {
		t.Fatal("no imports found")
	}
	for _, path := range pkg.Imports {
		if first, _, _ := strings.Cut(path, "/"); strings.Contains(first, ".") && !slices.Contains(allowed, path) {
			t.Errorf("import %q is not allowed", path)
		}
	}
}
