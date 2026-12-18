// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"go/build"
	"strings"
	"testing"
)

// TestImports enforces the layering in docs/ARCHITECTURE.md: the standard
// library and internal/proxy/jsonrpc only.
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
		if strings.Contains(first, ".") && path != "github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc" {
			t.Errorf("import %q is not allowed", path)
		}
	}
}
