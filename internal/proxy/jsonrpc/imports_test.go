// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import (
	"go/build"
	"strings"
	"testing"
)

// TestImports enforces the layering in docs/ARCHITECTURE.md: the standard
// library only.
func TestImports(t *testing.T) {
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.Imports) == 0 {
		t.Fatal("no imports found")
	}
	for _, path := range pkg.Imports {
		first, _, _ := strings.Cut(path, "/")
		if strings.Contains(first, ".") {
			t.Errorf("import %q is not allowed", path)
		}
	}
}
