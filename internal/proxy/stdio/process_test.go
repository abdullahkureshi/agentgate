// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
	"github.com/abdullahkureshi/agentgate/internal/proxy/relay"
	"github.com/abdullahkureshi/agentgate/tests/fixtures"
)

func TestMain(m *testing.M) { os.Exit(fixtures.Main(m)) }

// hour is a wait that a test must never reach the end of.
const hour = time.Hour

func closedChannel() <-chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}

// systemEnv is what a Go program needs to start and to use the network.
func systemEnv() []string {
	if v := os.Getenv("SYSTEMROOT"); v != "" {
		return []string{"SYSTEMROOT=" + v}
	}
	return nil
}

type process struct {
	*Process
	t     *testing.T
	log   *syncBuffer
	alive *fixtures.Alive
	dir   string
}

// startProcess runs the fake server and waits until it has started.
func startProcess(t *testing.T, mode string, change func(*Command, *ProcessOptions)) *process {
	t.Helper()
	p := &process{t: t, log: &syncBuffer{}, alive: fixtures.NewAlive(t), dir: t.TempDir()}
	c := Command{Path: fixtures.MCPServer(t), Args: []string{"--mode", mode, "--alive", p.alive.Addr}, Env: systemEnv(), Dir: p.dir}
	o := ProcessOptions{Limits: jsonrpc.Limits{MaxMessageBytes: 1 << 20}, Answer: relay.NewEra(nil).Answer, Logger: slog.New(slog.NewTextHandler(p.log, nil))}
	if change != nil {
		change(&c, &o)
	}
	var err error
	if p.Process, err = Start(c, o); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.stop(closedChannel()) })
	p.alive.WaitStarted(1)
	return p
}

// stop fails when Stop does not return.
func (p *process) stop(hurry <-chan struct{}) {
	p.t.Helper()
	done := make(chan struct{})
	go func() {
		p.Stop(hurry)
		close(done)
	}()
	receive(p.t, "end of Stop", done)
}

func (p *process) wantLog(texts ...string) {
	p.t.Helper()
	for _, text := range texts {
		if !strings.Contains(p.log.String(), text) {
			p.t.Errorf("the log has no %q:\n%s", text, p.log)
		}
	}
}

func toolRequest(id int64, tool string) relay.Request {
	return request(id, func(r *relay.Request) {
		r.Message.Params = fmt.Appendf(nil, `{"name":%q,"arguments":{"a":1}}`, tool)
	})
}

// TestProcessEnvironment: the server gets the listed variables and the directory,
// and nothing of the gateway.
func TestProcessEnvironment(t *testing.T) {
	t.Setenv("AGENTGATE_KEY", "agk_not-a-real-key")
	p := startProcess(t, "", func(c *Command, o *ProcessOptions) {
		c.Env = append(c.Env, "TOKEN="+fakeSecret)
		o.Secrets = []string{fakeSecret}
	})
	resp, err := p.Call(context.Background(), toolRequest(1, "env"))
	if err != nil {
		t.Fatal(err)
	}
	var result struct{ Content []struct{ Text string } }
	var got struct {
		Env []string
		Dir string
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(result.Content[0].Text), &got); err != nil {
		t.Fatal(err)
	}
	want := append(systemEnv(), "TOKEN="+fakeSecret)
	slices.Sort(got.Env)
	slices.Sort(want)
	if !slices.Equal(got.Env, want) {
		t.Errorf("environment = %q, want %q", got.Env, want)
	}
	asked, err := os.Stat(p.dir)
	if err != nil {
		t.Fatal(err)
	}
	if real, err := os.Stat(got.Dir); err != nil || !os.SameFile(asked, real) {
		t.Errorf("directory = %s (%v), want %s", got.Dir, err, p.dir)
	}
	p.stop(nil)
	p.wantLog("mcpserver ready", `msg="mcp server stderr"`)
}

// TestProcessStops: a server that ends when its input does is not killed. The
// waits are so long that the test would fail if Stop needed them.
func TestProcessStops(t *testing.T) {
	p := startProcess(t, "", nil)
	p.times = stopTimes{input: hour, inputHurry: hour, term: hour, termHurry: hour, kill: hour}
	var all sync.WaitGroup
	for range 3 {
		all.Go(func() { p.Stop(nil) })
	}
	p.stop(nil)
	all.Wait()
	p.alive.WaitEnded(1)
	p.wantLog("exit status 0", "connection to the MCP server closed")
	receive(t, "Done", p.Done())
	if _, err := p.Call(context.Background(), toolRequest(1, "echo")); err == nil {
		t.Error("a call after the end worked")
	}
	if err := p.Notify(context.Background(), &jsonrpc.Notification{Method: "x"}); err == nil {
		t.Error("a notification after the end worked")
	}
}

// TestProcessForced: a server that ignores the end of its input, and SIGTERM on
// Unix, is killed together with a process that it started.
func TestProcessForced(t *testing.T) {
	short := time.Millisecond
	for name, tt := range map[string]struct {
		times stopTimes
		hurry <-chan struct{}
	}{
		"normal": {stopTimes{input: short, inputHurry: hour, term: short, termHurry: hour, kill: hour}, nil},
		"hurry":  {stopTimes{input: hour, inputHurry: short, term: hour, termHurry: short, kill: hour}, closedChannel()},
	} {
		t.Run(name, func(t *testing.T) {
			p := startProcess(t, "ignore-eof,grandchild", nil)
			p.alive.WaitStarted(1)
			p.times = tt.times
			p.stop(tt.hurry)
			p.alive.WaitEnded(2)
			if strings.Contains(p.log.String(), "exit status 0") {
				t.Errorf("the server was not killed:\n%s", p.log)
			}
		})
	}
}

// TestProcessHurryLater: a signal arrives while Stop waits.
func TestProcessHurryLater(t *testing.T) {
	p := startProcess(t, "ignore-eof", nil)
	p.times = stopTimes{input: hour, inputHurry: time.Millisecond, term: hour, termHurry: time.Millisecond, kill: hour}
	hurry, done := make(chan struct{}), make(chan struct{})
	go func() {
		p.Stop(hurry)
		close(done)
	}()
	receive(t, "end of the writer", p.conn.w.done) // Stop has closed the input
	select {
	case <-done:
		t.Fatal("Stop did not wait")
	default:
	}
	close(hurry)
	receive(t, "end of Stop", done)
	p.alive.WaitEnded(1)
}

// TestProcessCrash: the call gets an error at once, and the process that the server
// started does not outlive it, although it holds the output open.
func TestProcessCrash(t *testing.T) {
	p := startProcess(t, "crash-on-call,grandchild", nil)
	p.alive.WaitStarted(1)
	if _, err := p.Call(context.Background(), toolRequest(1, "echo")); !errors.Is(err, errEnded) {
		t.Errorf("Call = %v", err)
	}
	receive(t, "Done", p.Done())
	p.alive.WaitEnded(2)
	p.stop(nil)
	p.wantLog("exit status 3", "mcpserver: fatal error")
}

// TestProcessGarbage: endless text on stdout ends the connection, and the server.
func TestProcessGarbage(t *testing.T) {
	p := startProcess(t, "garbage", nil)
	if _, err := p.Call(context.Background(), toolRequest(1, "echo")); !errors.Is(err, errEnded) {
		t.Errorf("Call = %v", err)
	}
	receive(t, "Done", p.Done())
	p.stop(nil)
	p.alive.WaitEnded(1)
	if strings.Contains(p.log.String(), "garbage ") {
		t.Error("text of the server's stdout is in the log")
	}
}

// TestProcessLongAnswer: the call fails, and the server can go on.
func TestProcessLongAnswer(t *testing.T) {
	p := startProcess(t, "long-line", nil)
	if _, err := p.Call(context.Background(), toolRequest(1, "echo")); !errors.Is(err, pipeline.ErrInvalidResult) {
		t.Errorf("Call = %v", err)
	}
	r := request(2, func(r *relay.Request) { r.Message.Method = "ping" })
	if _, err := p.Call(context.Background(), r); err != nil {
		t.Errorf("next call: %v", err)
	}
}

// TestProcessDoesNotRead: the pipe is full, so the writer is stuck in the middle of
// a message. Callers and Stop get away.
func TestProcessDoesNotRead(t *testing.T) {
	p := startProcess(t, "noread", nil)
	ctx, cancel := context.WithCancel(context.Background())
	big := relay.Request{Message: &jsonrpc.Request{ID: jsonrpc.IntID(1), Method: "x", Params: []byte(`["` + strings.Repeat("x", 1<<20) + `"]`)}}
	out := make(chan error, 2)
	call := func() {
		_, err := p.Call(ctx, big)
		out <- err
	}
	go call()
	big2 := big
	big2.Message = &jsonrpc.Request{ID: jsonrpc.IntID(2), Method: "x"}
	go func() {
		_, err := p.Call(ctx, big2)
		out <- err
	}()
	cancel()
	for range 2 {
		if err := receive(t, "end of the call", out); !errors.Is(err, context.Canceled) {
			t.Errorf("Call = %v", err)
		}
	}
	p.times = stopTimes{input: time.Millisecond, term: time.Millisecond, kill: hour}
	p.stop(nil)
	p.alive.WaitEnded(1)
	receive(t, "end of the writer", p.conn.w.done)
}

func TestStartRefuses(t *testing.T) {
	dir, program := t.TempDir(), fixtures.MCPServer(t)
	text := filepath.Join(dir, "text.txt")
	if err := os.WriteFile(text, []byte("no program"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]Command{
		"relative program":   {Path: filepath.Base(program), Dir: dir},
		"relative directory": {Path: program, Dir: "."},
		"no program":         {Path: filepath.Join(dir, "missing"), Dir: dir},
		"no directory":       {Path: program, Dir: filepath.Join(dir, "missing")},
		"not executable":     {Path: text, Dir: dir},
		"directory":          {Path: dir, Dir: dir},
	} {
		p, err := Start(c, ProcessOptions{Logger: slog.New(slog.DiscardHandler)})
		if err == nil {
			p.Stop(closedChannel())
			t.Errorf("%s: started", name)
		}
	}
}

func TestIsBatchFile(t *testing.T) {
	windows := runtime.GOOS == "windows"
	for path, want := range map[string]bool{
		`C:\x\npx.cmd`: windows, `C:\x\npx.CMD`: windows, `C:\x\a.bat`: windows, `C:\x\a.bat. .`: windows,
		`C:\x\node.exe`: false, `C:\cmd\node`: false, `/usr/bin/node`: false,
	} {
		if IsBatchFile(path) != want {
			t.Errorf("IsBatchFile(%q) = %t", path, !want)
		}
	}
}

// parentVariable makes the test binary start the fake server with these arguments
// and wait to be killed.
const parentVariable = "AGENTGATE_TEST_STDIO_PARENT"

// TestParentProcess is not a test. TestProcessGatewayKilled runs it as a process.
func TestParentProcess(t *testing.T) {
	args := os.Getenv(parentVariable)
	if args == "" {
		t.Skip("only runs as a child process")
	}
	program, rest, _ := strings.Cut(args, "\n")
	// Not t.TempDir: nobody would delete it.
	_, err := Start(Command{Path: program, Args: strings.Split(rest, "\n"), Env: systemEnv(), Dir: filepath.Dir(program)},
		ProcessOptions{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	select {}
}

// TestProcessGatewayKilled: nothing can run in a gateway that is killed, so the
// system has to end the server. Windows does it for everything that the server
// started, Linux for the server alone. Elsewhere only the end of its input tells
// the server.
func TestProcessGatewayKilled(t *testing.T) {
	mode, processes := "", 1
	switch runtime.GOOS {
	case "windows":
		mode, processes = "ignore-eof,grandchild", 2
	case "linux":
		mode = "ignore-eof"
	}
	alive := fixtures.NewAlive(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestParentProcess$") // #nosec G204 -- the test binary itself
	cmd.Env = append(os.Environ(), parentVariable+"="+strings.Join([]string{fixtures.MCPServer(t), "--mode", mode, "--alive", alive.Addr}, "\n"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	alive.WaitStarted(processes)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	alive.WaitEnded(processes)
}

// TestProcessBrokenEnds: a server that ended the connection itself, or that writes
// garbage, does not get the long waits for a clean end.
func TestProcessBrokenEnds(t *testing.T) {
	p := startProcess(t, "garbage", nil)
	p.times = stopTimes{input: hour, inputHurry: time.Millisecond, term: hour, termHurry: time.Millisecond, kill: hour}
	if _, err := p.Call(context.Background(), toolRequest(1, "echo")); !errors.Is(err, errEnded) {
		t.Errorf("Call = %v", err)
	}
	receive(t, "Done", p.Done())
	p.stop(nil)
	p.alive.WaitEnded(1)
}
