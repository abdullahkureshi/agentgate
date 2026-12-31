// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
	"github.com/abdullahkureshi/agentgate/internal/proxy/relay"
)

// Command is the program of an MCP server.
type Command struct {
	Path string   // absolute
	Args []string // without the program
	Env  []string // complete: nothing is inherited
	Dir  string   // absolute
}

// ProcessOptions configures a Process.
type ProcessOptions struct {
	Limits  jsonrpc.Limits                           // for messages of the server
	Answer  func(*jsonrpc.Request) *jsonrpc.Response // answers the server's requests; must not block
	Stall   time.Duration                            // how long the server may leave a message unread; 0: 90 s
	Secrets []string                                 // not shown in the log
	Logger  *slog.Logger                             // nil: slog.Default()
}

// Process is an MCP server that runs as a child process. It implements relay.Link.
type Process struct {
	log     *slog.Logger
	conn    *conn
	exited  chan struct{} // closed when the main process has ended
	drained chan struct{} // closed when its output was read to the end
	times   stopTimes

	stopOnce sync.Once
	stopped  chan struct{}

	mu   sync.Mutex
	tree *tree // nil after the end of the main process
}

// tree is the main process with everything that it started. Each system has its
// own implementation:
//
//	prepare(cmd)     before cmd.Start
//	contain(cmd)     after it; on an error, the process does no longer run
//	tree.terminate() asks to end; false when the system has no way to ask
//	tree.kill()      ends all of them; can be called twice
//	tree.free()      releases what the system holds for the tree

// stopTimes says how long Stop waits after each step.
type stopTimes struct {
	input, inputHurry time.Duration // after closing stdin
	term, termHurry   time.Duration // after asking to end
	kill              time.Duration // after killing
}

var defaultStopTimes = stopTimes{
	input: 2 * time.Second, inputHurry: 150 * time.Millisecond,
	term: time.Second, termHurry: 150 * time.Millisecond,
	kill: time.Second,
}

// outputLimit is how long the output can stay open after the main process has
// ended. Longer means that a process got away and holds it.
const outputLimit = time.Second

// Start runs the program without a shell and connects to it.
func Start(c Command, o ProcessOptions) (*Process, error) {
	if !filepath.IsAbs(c.Path) || !filepath.IsAbs(c.Dir) {
		return nil, errors.New("stdio: the program and its directory must be absolute paths")
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	// Windows adds an extension such as .exe to a path. Do that first, so that the
	// program that is checked is the one that runs.
	path, err := exec.LookPath(c.Path)
	if err != nil {
		return nil, fmt.Errorf("stdio: %w", err)
	}
	if IsBatchFile(path) {
		return nil, errors.New("stdio: Windows runs batch files in a shell, so they cannot be started")
	}
	// The operator chooses the command in gateway.yaml. No message of a client gets
	// here, and there is no shell.
	cmd := exec.Command(path, c.Args...)   // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd.Env = append([]string{}, c.Env...) // nil would mean: inherit everything
	cmd.Dir = c.Dir
	if err := prepare(cmd); err != nil {
		return nil, err
	}

	// Not cmd.StdoutPipe: Wait closes that, and output just before the end is lost.
	var p pipes
	defer p.closeChild()
	if err := p.open(cmd); err != nil {
		p.closeOwn()
		return nil, fmt.Errorf("stdio: %w", err)
	}
	proc := &Process{log: o.Logger, exited: make(chan struct{}), drained: make(chan struct{}), stopped: make(chan struct{}), times: defaultStopTimes}
	started := make(chan error)
	go proc.run(cmd, started)
	if err := <-started; err != nil {
		p.closeOwn()
		return nil, fmt.Errorf("stdio: cannot start the MCP server: %w", err)
	}
	proc.conn = newConn(p.in, p.out, o.Limits, o.Stall, o.Answer, o.Logger)
	go proc.watch(p.out, p.err, newStderrLog(o.Logger, o.Secrets, time.Now))
	return proc, nil
}

// IsBatchFile reports whether Windows would run the program at path in a shell. It
// ignores dots and spaces at the end of a name, and so does this function.
func IsBatchFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(strings.TrimRight(path, ". ")))
	return runtime.GOOS == "windows" && (ext == ".bat" || ext == ".cmd")
}

// pipes are the gateway's ends of the three pipes, and the child's.
type pipes struct {
	in, out, err *os.File
	child        []*os.File
}

func (p *pipes) open(cmd *exec.Cmd) error {
	inR, inW, err := os.Pipe()
	if err != nil {
		return err
	}
	p.in, p.child = inW, append(p.child, inR)
	outR, outW, err := os.Pipe()
	if err != nil {
		return err
	}
	p.out, p.child = outR, append(p.child, outW)
	errR, errW, err := os.Pipe()
	if err != nil {
		return err
	}
	p.err, p.child = errR, append(p.child, errW)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, errW
	return nil
}

func (p *pipes) closeChild() {
	for _, f := range p.child {
		_ = f.Close()
	}
}

func (p *pipes) closeOwn() {
	for _, f := range []*os.File{p.in, p.out, p.err} {
		if f != nil {
			_ = f.Close()
		}
	}
}

// run starts the program and waits for its end. It keeps its thread, because Linux
// kills the child when the thread ends that started it (go.dev/issue/27505).
func (p *Process) run(cmd *exec.Cmd, started chan<- error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	begin := time.Now()
	if err := cmd.Start(); err != nil {
		started <- err
		return
	}
	t, err := contain(cmd)
	if err != nil {
		_ = cmd.Wait()
		started <- err
		return
	}
	p.tree = t
	started <- nil

	_ = cmd.Wait() // the state says all
	// What the server has started ends with it, or it would keep the pipes open.
	// On Unix the ID of the group stays taken as long as a process is in it. When the
	// group is empty, the system could give its ID to a new group before kill. That
	// needs all other IDs to be used up within microseconds, so it is accepted.
	p.mu.Lock()
	p.tree.kill()
	p.tree.free()
	p.tree = nil
	p.mu.Unlock()
	p.log.Info("the process of the MCP server ended", "state", cmd.ProcessState.String(), "uptime", time.Since(begin).Round(time.Millisecond).String())
	close(p.exited)
}

// watch reads stderr, and ends the connection when the process has ended but
// something still holds its output.
func (p *Process) watch(stdout, stderr *os.File, text *stderrLog) {
	defer close(p.drained)
	copied := make(chan struct{})
	go func() {
		text.copy(stderr)
		close(copied)
	}()
	<-p.exited
	limit := time.NewTimer(outputLimit)
	defer limit.Stop()
	for _, open := range []struct {
		done <-chan struct{}
		file io.Closer
	}{{p.conn.eof, stdout}, {copied, stderr}} {
		select {
		case <-open.done:
			_ = open.file.Close()
		case <-limit.C:
			limit.Reset(0) // for the other one
			p.log.Warn("the output of the MCP server is still open after its end; a process that it started may be left")
			go func() { _ = open.file.Close() }() // can block as long as the read
		}
	}
	p.conn.end("")
	p.conn.w.close()
	p.log.Info("connection to the MCP server closed", "dropped", p.conn.statistics())
}

// Call implements relay.Link.
func (p *Process) Call(ctx context.Context, r relay.Request) (*jsonrpc.Response, error) {
	return p.conn.Call(ctx, r)
}

// Notify implements relay.Link.
func (p *Process) Notify(ctx context.Context, n *jsonrpc.Notification) error {
	return p.conn.Notify(ctx, n)
}

// Done is closed when the server cannot be used any more: it has ended, closed its
// output or its input, stopped reading, or wrote too much that is no message. Then
// call Stop.
func (p *Process) Done() <-chan struct{} { return p.conn.done }

// Stop ends the server: first by closing its input, then on Unix with SIGTERM, then
// by force. It returns when the server has ended, with everything that it started
// itself. On Unix, a process that made its own session gets away. While hurry is
// closed, or when it is closed later, Stop waits only briefly. All calls return at
// the end of the first one.
func (p *Process) Stop(hurry <-chan struct{}) {
	p.stopOnce.Do(func() {
		defer close(p.stopped)
		select {
		case <-p.conn.done:
			// It ended the connection itself.
			now := make(chan struct{})
			close(now)
			hurry = now
		default:
		}
		p.conn.w.close() // closes the input after the last message
		if !p.wait(p.times.input, p.times.inputHurry, hurry) {
			if !p.terminate() || !p.wait(p.times.term, p.times.termHurry, hurry) {
				p.kill()
				if !p.wait(p.times.kill, p.times.kill, nil) {
					p.log.Error("the MCP server does not end")
					return
				}
			}
		}
		<-p.drained
	})
	<-p.stopped
}

// terminate asks the processes to end, and reports whether that is possible.
func (p *Process) terminate() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tree != nil && p.tree.terminate()
}

func (p *Process) kill() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tree != nil {
		p.tree.kill()
	}
}

// wait returns true when the process has ended in time: normal, or short from when
// hurry is closed.
func (p *Process) wait(normal, short time.Duration, hurry <-chan struct{}) bool {
	timer := time.NewTimer(normal)
	defer timer.Stop()
	for {
		select {
		case <-p.exited:
			return true
		case <-timer.C:
			select {
			case <-p.exited:
				return true
			default:
				return false
			}
		case <-hurry:
			hurry = nil
			timer.Reset(short)
		}
	}
}
