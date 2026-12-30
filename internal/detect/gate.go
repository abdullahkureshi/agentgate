// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"context"
	"runtime"
)

// largePayload is the size in bytes from which a payload counts as large. One of
// this size that is made to be slow takes about 0.1 s, one of 1 MiB many seconds.
const largePayload = 64 << 10

// gate limits how many scans run at once, so that slow ones leave a processor for
// everything else. Large payloads get one place less than there are, so that they
// cannot take all of them from the small ones. With a single place both share it.
type gate struct {
	all, large chan struct{} // each holds one token per scan
}

func newGate(places int) gate {
	return gate{all: make(chan struct{}, places), large: make(chan struct{}, max(1, places-1))}
}

// parallelScans is one less than the processors that Go uses, and at least 1.
func parallelScans() int { return max(1, runtime.GOMAXPROCS(0)-1) }

// enter waits for a place for a payload of this size. It returns the error of ctx
// when that is over first. The caller calls leave exactly once.
func (g gate) enter(ctx context.Context, size int) (leave func(), err error) {
	leave = func() { <-g.all }
	if size >= largePayload {
		select {
		case g.large <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		leave = func() { <-g.all; <-g.large }
	}
	select {
	case g.all <- struct{}{}:
		return leave, nil
	case <-ctx.Done():
		if size >= largePayload {
			<-g.large
		}
		return nil, ctx.Err()
	}
}
