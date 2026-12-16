// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// FieldError is one problem in the configuration.
type FieldError struct {
	// Path is the field, for example "upstreams[1].url"; empty for the
	// document as a whole.
	Path string
	// Reason says what is wrong. It never contains a secret value.
	Reason string
}

// String formats the problem as "path: reason".
func (e FieldError) String() string {
	if e.Path == "" {
		return "(root): " + e.Reason
	}
	return e.Path + ": " + e.Reason
}

// ValidationError lists every problem found in a configuration file.
type ValidationError struct {
	File     string
	Problems []FieldError
}

// Error lists the problems, one per line, sorted by field path.
func (e *ValidationError) Error() string {
	var b strings.Builder
	n := len(e.Problems)
	noun := "problems"
	if n == 1 {
		noun = "problem"
	}
	fmt.Fprintf(&b, "invalid configuration %s: %d %s", e.File, n, noun)
	for _, p := range e.Problems {
		b.WriteString("\n  ")
		b.WriteString(p.String())
	}
	return b.String()
}

// errorList collects problems while a file is checked.
type errorList []FieldError

// add records a problem at the field given as path segments. Numeric
// segments are array indexes.
func (l *errorList) add(path []string, reason string) {
	*l = append(*l, FieldError{Path: formatPath(path), Reason: reason})
}

func (l *errorList) addAll(problems []FieldError) {
	*l = append(*l, problems...)
}

// asError returns the problems sorted and without duplicates.
func (l errorList) asError(file string) *ValidationError {
	sorted := append([]FieldError(nil), l...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Path != sorted[j].Path {
			return sorted[i].Path < sorted[j].Path
		}
		return sorted[i].Reason < sorted[j].Reason
	})
	out := sorted[:0]
	for i, p := range sorted {
		if i > 0 && p == sorted[i-1] {
			continue
		}
		out = append(out, p)
	}
	return &ValidationError{File: file, Problems: out}
}

var plainKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

// formatPath turns path segments into "upstreams[1].url". Numeric segments
// become indexes; keys that are not plain identifiers are quoted.
func formatPath(path []string) string {
	var b strings.Builder
	for _, seg := range path {
		switch {
		case isIndex(seg):
			b.WriteString("[" + seg + "]")
		case plainKey.MatchString(seg):
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(seg)
		default:
			b.WriteString("[" + strconv.Quote(seg) + "]")
		}
	}
	return b.String()
}

func isIndex(seg string) bool {
	if seg == "" {
		return false
	}
	for _, r := range seg {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
