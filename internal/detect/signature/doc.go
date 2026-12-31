// SPDX-License-Identifier: Apache-2.0

// Package signature finds known prompt injection phrasing in normalised text.
//
// A [Pack] is a set of rules loaded from YAML. Each rule has a regular
// expression, anchors and a score. A [Scanner] looks for the anchors of all rules
// in one pass and runs an expression only around them. The hits are the same as
// if every expression ran over the whole text.
//
// Scores are integers in hundredths, because 0.7 + 0.1 is less than 0.8 in
// floating point.
//
// docs/injection-rules.md describes the format of the rules and the scoring.
package signature
