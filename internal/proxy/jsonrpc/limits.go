// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import "errors"

// Default limits.
const (
	DefaultMaxMessageBytes  = 1 << 20 // 1 MiB
	DefaultMaxDepth         = 64
	DefaultMaxBatchElements = 100
	DefaultMaxIDBytes       = 256
	DefaultMaxMethodBytes   = 256

	// MaxDepthCeiling is the largest MaxDepth accepted. The validator
	// recurses once per nesting level, so the ceiling bounds stack use.
	MaxDepthCeiling = 1024
)

// ErrInvalidLimits is returned by Limits.Validate for a negative limit or a
// depth over MaxDepthCeiling.
var ErrInvalidLimits = errors.New("jsonrpc: invalid limits")

// Limits bounds the work the parser does for one message. A zero field means
// its default; a negative field is a configuration error. Request and
// response directions can use different values: the parser takes the limits
// per call.
type Limits struct {
	// MaxMessageBytes is the largest accepted message, in bytes.
	MaxMessageBytes int
	// MaxDepth is the deepest accepted nesting of objects and arrays. The
	// top-level value is depth 1.
	MaxDepth int
	// MaxBatchElements is the largest accepted batch.
	MaxBatchElements int
	// MaxIDBytes is the longest accepted string ID, after unescaping.
	MaxIDBytes int
	// MaxMethodBytes is the longest accepted method name, after unescaping.
	MaxMethodBytes int
}

// DefaultLimits returns the default limits.
func DefaultLimits() Limits {
	return Limits{
		MaxMessageBytes:  DefaultMaxMessageBytes,
		MaxDepth:         DefaultMaxDepth,
		MaxBatchElements: DefaultMaxBatchElements,
		MaxIDBytes:       DefaultMaxIDBytes,
		MaxMethodBytes:   DefaultMaxMethodBytes,
	}
}

// Validate reports ErrInvalidLimits when a field is negative or MaxDepth is
// over MaxDepthCeiling.
func (l Limits) Validate() error {
	if l.MaxMessageBytes < 0 || l.MaxDepth < 0 || l.MaxBatchElements < 0 ||
		l.MaxIDBytes < 0 || l.MaxMethodBytes < 0 || l.MaxDepth > MaxDepthCeiling {
		return ErrInvalidLimits
	}
	return nil
}

// withDefaults validates l and replaces zero fields with defaults.
func (l Limits) withDefaults() (Limits, error) {
	if err := l.Validate(); err != nil {
		return Limits{}, err
	}
	d := DefaultLimits()
	if l.MaxMessageBytes == 0 {
		l.MaxMessageBytes = d.MaxMessageBytes
	}
	if l.MaxDepth == 0 {
		l.MaxDepth = d.MaxDepth
	}
	if l.MaxBatchElements == 0 {
		l.MaxBatchElements = d.MaxBatchElements
	}
	if l.MaxIDBytes == 0 {
		l.MaxIDBytes = d.MaxIDBytes
	}
	if l.MaxMethodBytes == 0 {
		l.MaxMethodBytes = d.MaxMethodBytes
	}
	return l, nil
}
