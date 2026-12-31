// SPDX-License-Identifier: Apache-2.0

// Package fixtures builds the programs that tests start as processes.
package fixtures

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const limit = 60 * time.Second // for things that must happen

var built struct {
	once sync.Once
	dir  string
	path string
	err  error
}

// Main is the TestMain of a package that uses MCPServer. It returns the exit code.
// It fails when the program cannot be deleted at the end: on Windows that means
// that a test has left a process behind.
func Main(m *testing.M) int {
	code := m.Run()
	if built.dir == "" {
		return code
	}
	var err error
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if err = os.RemoveAll(built.dir); err == nil {
			return code
		}
	}
	fmt.Fprintln(os.Stderr, "fixtures: is a process left behind?", err)
	return max(code, 1)
}

// MCPServer returns the path of the program in tests/fixtures/mcpserver. It builds
// it once per test process.
func MCPServer(t testing.TB) string {
	t.Helper()
	built.once.Do(func() {
		if built.dir, built.err = os.MkdirTemp("", "agentgate-test-"); built.err != nil {
			return
		}
		built.path = filepath.Join(built.dir, "mcpserver")
		if runtime.GOOS == "windows" {
			built.path += ".exe"
		}
		out, err := exec.Command("go", "build", "-o", built.path, "github.com/abdullahkureshi/agentgate/tests/fixtures/mcpserver").CombinedOutput() // #nosec G204 -- fixed arguments
		if err != nil {
			built.err = fmt.Errorf("%w\n%s", err, out)
		}
	})
	if built.err != nil {
		t.Fatal(built.err)
	}
	return built.path
}

// Alive notices the end of processes. A process that gets Addr in --alive connects
// and stays connected as long as it lives. It ends by itself when the test does.
type Alive struct {
	Addr string

	t     testing.TB
	names chan string // of the processes that have connected
	ended chan string // of the ones that have ended
}

// NewAlive starts to listen on the loopback interface.
func NewAlive(t testing.TB) *Alive {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := &Alive{Addr: l.Addr().String(), t: t, names: make(chan string, 16), ended: make(chan string, 16)}
	var (
		mu    sync.Mutex
		conns []net.Conn
		done  bool
	)
	t.Cleanup(func() {
		_ = l.Close()
		mu.Lock()
		defer mu.Unlock()
		done = true
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if done {
				_ = c.Close()
			}
			conns = append(conns, c)
			mu.Unlock()
			go func() {
				r := bufio.NewReader(c)
				name, err := r.ReadString('\n')
				if err != nil {
					return
				}
				name = strings.TrimSpace(name)
				a.names <- name
				_, _ = io.Copy(io.Discard, r)
				a.ended <- name
			}()
		}
	}()
	return a
}

// WaitStarted waits until n processes have connected.
func (a *Alive) WaitStarted(n int) {
	a.t.Helper()
	a.wait("started", a.names, n)
}

// WaitEnded waits until n processes have ended.
func (a *Alive) WaitEnded(n int) {
	a.t.Helper()
	a.wait("ended", a.ended, n)
}

func (a *Alive) wait(what string, from <-chan string, n int) {
	a.t.Helper()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	var got []string
	for len(got) < n {
		select {
		case name := <-from:
			got = append(got, name)
		case <-timer.C:
			a.t.Fatalf("%d processes should have %s, but only %q did", n, what, got)
		}
	}
}
