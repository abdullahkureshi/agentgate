// SPDX-License-Identifier: Apache-2.0

//go:build unix

package stdio

import (
	"strings"
	"testing"
	"time"
)

// TestProcessTerminated: a server that does not notice the end of its input gets
// SIGTERM before SIGKILL.
func TestProcessTerminated(t *testing.T) {
	p := startProcess(t, "noread", nil)
	p.times = stopTimes{input: time.Millisecond, term: hour, kill: hour}
	p.stop(nil)
	p.alive.WaitEnded(1)
	p.wantLog("signal: terminated")
}

// TestProcessDetached: a process in a session of its own gets away, which is a
// documented limit. It holds the output of the server open, and Stop ends anyway.
func TestProcessDetached(t *testing.T) {
	p := startProcess(t, "detached", nil)
	p.alive.WaitStarted(1)
	p.stop(nil)
	p.alive.WaitEnded(1) // the server; the other one ends with the test
	p.wantLog("a process that it started may be left")
	receive(t, "Done", p.Done())
	if n := strings.Count(p.log.String(), "may be left"); n > 2 {
		t.Errorf("%d warnings", n)
	}
}
