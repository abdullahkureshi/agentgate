// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"go/build"
	"strings"
	"testing"
)

// TestImports keeps the package a leaf: the standard library only.
func TestImports(t *testing.T) {
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.Imports) == 0 {
		t.Fatal("no imports found")
	}
	for _, path := range pkg.Imports {
		if first, _, _ := strings.Cut(path, "/"); strings.Contains(first, ".") {
			t.Errorf("import %q is not allowed", path)
		}
	}
}
