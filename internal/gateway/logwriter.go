// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const logQueue = 256 // lines

// logWriter writes log lines from one goroutine. A client that does not read the
// gateway's stderr would otherwise block every call that logs something. Lines that
// find no room are dropped and counted.
type logWriter struct {
	w       io.Writer
	lines   chan []byte
	dropped atomic.Uint64

	once    sync.Once
	closing chan struct{}
	done    chan struct{}
}

func newLogWriter(w io.Writer) *logWriter {
	l := &logWriter{w: w, lines: make(chan []byte, logQueue), closing: make(chan struct{}), done: make(chan struct{})}
	go l.run()
	return l
}

// Write takes one line. It never waits and never fails.
func (l *logWriter) Write(p []byte) (int, error) {
	select {
	case l.lines <- bytes.Clone(p):
	default:
		l.dropped.Add(1)
	}
	return len(p), nil
}

func (l *logWriter) run() {
	defer close(l.done)
	for {
		var line []byte
		select {
		case line = <-l.lines:
		case <-l.closing:
			select {
			case line = <-l.lines:
			default:
				l.report()
				return
			}
		}
		_, _ = l.w.Write(line) // nobody is left to tell
		l.report()
	}
}

// report says how many lines are missing at this place.
func (l *logWriter) report() {
	if n := l.dropped.Swap(0); n > 0 {
		_, _ = fmt.Fprintf(l.w, `{"time":%q,"level":"WARN","msg":"log lines were dropped, because nobody read them in time","lines":%d}`+"\n", time.Now().Format(time.RFC3339Nano), n)
	}
}

// close writes what is queued, but waits for that no longer than limit.
func (l *logWriter) close(limit time.Duration) {
	l.once.Do(func() { close(l.closing) })
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-l.done:
	case <-timer.C:
	}
}
