// SPDX-License-Identifier: Apache-2.0

// Package rules embeds the detection rules in this directory, so that a gateway
// cannot start without them or with a changed copy.
//
// All rules were written for this project. None is copied from another rule pack
// or from a dataset.
package rules

import (
	"embed"
	"io/fs"
)

//go:embed injection/*.yaml
var files embed.FS

// Injection returns the files of the prompt injection pack.
func Injection() fs.FS {
	sub, err := fs.Sub(files, "injection")
	if err != nil {
		panic(err) // only for an invalid path
	}
	return sub
}
