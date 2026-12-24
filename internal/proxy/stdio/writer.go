// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"context"
	"errors"
	"io"
	"sync"
)

var errClosed = errors.New("stdio: the connection is closed")

// writer writes whole messages from one goroutine, so that nobody else can block
// on the pipe.
type writer struct {
	w     io.Writer
	queue chan []byte // messages whose sender waits for room
	extra chan []byte // messages that are dropped when there is no room

	closeOnce sync.Once
	closing   chan struct{}
	done      chan struct{} // closed when the goroutine has ended
	err       error         // why, readable after done; nil after close
}

// newWriter starts a writer. When it ends and w is an io.Closer, it closes w.
func newWriter(w io.Writer, queue, extra int) *writer {
	wr := &writer{w: w, queue: make(chan []byte, queue), extra: make(chan []byte, extra), closing: make(chan struct{}), done: make(chan struct{})}
	go wr.run()
	return wr
}

func (w *writer) run() {
	defer close(w.done)
	defer func() {
		if c, ok := w.w.(io.Closer); ok {
			_ = c.Close()
		}
	}()
	for {
		var b []byte
		select {
		case b = <-w.queue:
		case b = <-w.extra:
		case <-w.closing:
			// What is queued now is still written.
			select {
			case b = <-w.queue:
			case b = <-w.extra:
			default:
				return
			}
		}
		if _, w.err = w.w.Write(b); w.err != nil {
			return
		}
	}
}

// send hands a message over. After nil it will be written, unless the pipe breaks.
func (w *writer) send(ctx context.Context, b []byte) error {
	select {
	case <-w.closing:
		return errClosed
	default:
	}
	select {
	case w.queue <- b:
		return nil
	case <-w.done:
		return errClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// offer puts b into the channel if there is room.
func offer(to chan<- []byte, b []byte) bool {
	select {
	case to <- b:
		return true
	default:
		return false
	}
}

// close ends the writer after the queued messages. It does not wait.
func (w *writer) close() { w.closeOnce.Do(func() { close(w.closing) }) }
