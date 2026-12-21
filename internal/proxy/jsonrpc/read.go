// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import (
	"fmt"
	"io"
	"math"
)

// ReadMessage reads one message from r and parses it with Parse's rules. It
// reads at most MaxMessageBytes+1 bytes through io.LimitReader: when r holds
// more than the limit, it returns the size rejection without reading or
// decoding the rest.
//
// A read error from r is returned wrapped, not as a *Rejection; the caller
// decides how to map it. Framing (one message per line on stdio, one per
// HTTP body) belongs to the transport, which hands each frame's reader here.
func ReadMessage(r io.Reader, lim Limits) (Parsed, error) {
	lim, err := lim.withDefaults()
	if err != nil {
		return Parsed{}, &Rejection{ID: NullID(), Err: InternalError()}
	}
	// One byte over the limit is enough to detect an oversized message. At
	// math.MaxInt64 the extra byte would overflow, and no input is that long.
	n := int64(lim.MaxMessageBytes)
	if n < math.MaxInt64 {
		n++
	}
	b, err := io.ReadAll(io.LimitReader(r, n))
	if len(b) > lim.MaxMessageBytes {
		return Parsed{}, &Rejection{ID: NullID(), Err: errSize(lim.MaxMessageBytes)}
	}
	if err != nil {
		return Parsed{}, fmt.Errorf("jsonrpc: read message: %w", err)
	}
	// b is our own buffer, so Parse does not need to copy it.
	return parse(b, lim, false)
}
