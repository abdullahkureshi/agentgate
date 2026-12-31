// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/identity"
	"github.com/abdullahkureshi/agentgate/tests/fixtures"
)

// TestStdioSmuggling: many MCP servers read text lines, and for them a CR ends a
// line too. The argument of an allowed call would then be a message of its own that
// no rule has seen. The same goes for a result and the client.
func TestStdioSmuggling(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy"})
	c.open("2025-11-25")
	hidden := stdioCall(9001, "delete_all", "{}", "")
	c.write(stdioCall(1, "echo", "{\"a\":\r"+hidden+"\r}", ""))
	if got := c.want(`"id":1,"result":`); strings.Contains(got, "\r") {
		t.Errorf("the client got a CR: %q", got)
	}
	c.close(0)
	received := c.received()
	if strings.Contains(received, "\r") {
		t.Errorf("the MCP server got a CR: %q", received)
	}
	if !strings.Contains(received, `"arguments":{"a": `+hidden+" }") {
		t.Errorf("the argument has changed: %s", received)
	}
	c.wantEvents("initialize allow", "notifications/initialized allow", "tools/call allow echo")
}

// TestStdioManyCalls: each answer belongs to its call, also when hundreds run at
// once, and each call has one event.
func TestStdioManyCalls(t *testing.T) {
	const calls = 500
	c := startClient(t, stdioSetup{era: "legacy", config: "limits: { max_concurrent_calls: 1024 }"})
	c.open("2025-11-25")
	var b strings.Builder
	for i := range calls {
		b.WriteString(stdioCall(i, "echo", fmt.Sprintf(`{"n":"#%d#"}`, i), "") + "\n")
	}
	written := make(chan struct{})
	go func() {
		defer close(written)
		_, _ = io.WriteString(c.in, b.String())
	}()
	seen := map[string]bool{}
	for range calls {
		line := c.want(`"result":`)
		_, id, _ := strings.Cut(line, `"id":`)
		id, _, _ = strings.Cut(id, ",")
		if seen[id] || !strings.Contains(line, `\"#`+id+`#\"`) {
			t.Fatalf("a second answer, or one of another call: %s", line)
		}
		seen[id] = true
	}
	<-written
	c.close(0)
	if n := len(c.events()); n != 2+calls {
		t.Errorf("%d events, want %d", n, 2+calls)
	}
}

// TestStdioSecretOnStderr: a server that prints the token it got does not bring it
// into the log.
func TestStdioSecretOnStderr(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy", mode: "print-token"})
	c.waitLog("token=[REDACTED].", 1)
	c.close(0)
	if strings.Contains(c.log.String(), stdioToken) {
		t.Error("the token is in the log")
	}
}

// TestStdioSizeLimits: both limits of gateway.yaml are in use, each for its side.
func TestStdioSizeLimits(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy", config: "limits: { max_request_bytes: 3000, max_response_bytes: 2000 }"})
	c.open("2025-11-25")
	argument := func(n int) string { return `{"a":"` + strings.Repeat("x", n) + `"}` }
	c.write(stdioCall(1, "echo", argument(1500), ""))
	c.want(`"id":1,"result":`)
	c.write(stdioCall(2, "echo", argument(2500), ""))
	c.want(`"id":2,"error":{"code":-31001`, "upstream.invalid_result")
	c.write(stdioCall(3, "echo", argument(3500), ""))
	c.want(`"id":null,"error":{"code":-32600`, "3000 bytes")
	c.close(0)
	if n := strings.Count(c.received(), `"tools/call"`); n != 2 {
		t.Errorf("%d calls reached the MCP server, want 2", n)
	}
}

// TestStdioEndsWhileServerDoesNotRead: the pipe to the MCP server is full, and the
// client has sent more messages before it closed its input. The time to end does not
// depend on their number.
func TestStdioEndsWhileServerDoesNotRead(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy", mode: "stop-reading"})
	c.write(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
	c.want(`"id":0,"result":`)
	c.write(stdioCall(1, "echo", `{"a":"`+strings.Repeat("x", 300_000)+`"}`, ""))
	for range 500 {
		c.write(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	}
	begin := time.Now()
	_ = c.in.Close()
	c.want(`"id":1,"error":`, "request cancelled")
	c.close(0)
	took := time.Since(begin)
	t.Logf("the end took %s", took)
	if took > 9*time.Second { // 2.1 s, on Unix up to 3.1 s; one notification alone would wait 10 s
		t.Error("the end was held up")
	}
	c.alive.WaitEnded(1)
	// Notifications can overtake the call, so some of them reach the pipe.
	if events := c.events(); !slices.Contains(events, "tools/call deny gateway.cancelled echo") {
		t.Errorf("the call has no event: %q", events)
	}
}

// TestStdioBurst: a client sends many calls at once with notifications between them.
// The MCP server is healthy, so every call has exactly one answer, every notification
// has its event, and nothing is refused because messages wait for a notification.
func TestStdioBurst(t *testing.T) {
	for _, calls := range []int{100, 300, 1000} {
		for name, perAnswer := range map[string]time.Duration{"fast client": 0, "slow client": time.Millisecond} {
			t.Run(fmt.Sprint(calls, " ", name), func(t *testing.T) {
				c := startClient(t, stdioSetup{era: "legacy", unread: true})
				out := bufio.NewReader(c.out)
				read := func() string {
					line, err := out.ReadString('\n')
					if err != nil {
						t.Fatal(err)
					}
					return line
				}
				limit := time.AfterFunc(stdioLimit, func() { _ = c.cmd.Process.Kill() }) // ends a read that waits
				defer limit.Stop()
				c.write(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
				read()
				lines := []string{`{"jsonrpc":"2.0","method":"notifications/initialized"}`}
				for id := 1; id <= calls; id++ {
					lines = append(lines, stdioCall(id, "echo", "{}", ""))
					if id%5 == 0 {
						lines = append(lines, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"unknown"}}`)
					}
				}
				go func() { _, _ = io.WriteString(c.in, strings.Join(lines, "\n")+"\n") }()

				answers := map[int]int{}
				for range calls {
					var m struct{ ID int }
					if line := read(); json.Unmarshal([]byte(line), &m) != nil || m.ID < 1 || m.ID > calls {
						t.Fatalf("not an answer to a call: %s", line)
					}
					if answers[m.ID]++; answers[m.ID] > 1 {
						t.Errorf("call %d has a second answer", m.ID)
					}
					time.Sleep(perAnswer)
				}
				// The last notification comes after the last call.
				c.write(stdioCall(calls+1, "echo", "{}", ""))
				read()
				_ = c.in.Close()
				c.waitExit(0)
				n := 0
				for _, e := range c.events() {
					if e == "notifications/cancelled allow" {
						n++
					}
				}
				if n != calls/5 {
					t.Errorf("%d cancellations have an event, want %d", n, calls/5)
				}
				if n := strings.Count(c.log.String(), "too many messages are waiting"); n != 0 {
					t.Errorf("%d messages were refused because of a notification", n)
				}
			})
		}
	}
}

// TestStdioServerClosesInput: the MCP server lives but takes no more messages, so
// the gateway ends and the client can start it again.
func TestStdioServerClosesInput(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy", mode: "close-input"})
	c.write(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
	c.want(`"id":0,"result":`)
	c.waitLog("stdin is closed", 1)
	c.write(stdioCall(1, "echo", "{}", ""))
	c.want(`"id":1,"error":{"code":-31001`, "upstream.unavailable")
	c.waitExit(1) // by itself
	c.alive.WaitEnded(1)
	c.wantEvents("initialize allow", "tools/call upstream_error upstream.unavailable echo")
	if !strings.Contains(c.log.String(), "agentgate: stdio: the MCP server ended") {
		t.Error("the reason is not on stderr")
	}
}

// TestStdioRefusesProgram: more reasons not to start, all about the program that
// the configuration names and what it would get.
func TestStdioRefusesProgram(t *testing.T) {
	dir := t.TempDir()
	key, hash := identity.GenerateKey()
	write := func(name, text string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	noProgram := write("text.exe", "not a program", 0o700)
	batch := write("batch.cmd", "@echo off\r\n", 0o700)
	server := fixtures.MCPServer(t)
	batchCode, batchReason := 2, "is a batch file"
	if runtime.GOOS != "windows" { // a file like any other, but with no known format
		batchCode, batchReason = 1, "cannot start the MCP server"
	}
	for name, tt := range map[string]struct {
		upstream string
		env      string
		code     int
		stderr   string
	}{
		"relative program": {"command: ['./server']", "", 2, "upstreams[0].command[0]: must be an absolute path"},
		"missing program":  {"command: ['agentgate-test-no-such-program']", "", 2, "upstreams[0].command[0]: no such program"},
		"batch file":       {"command: ['" + batch + "']", "", batchCode, batchReason},
		"no program":       {"command: ['" + noProgram + "']", "", 1, "cannot start the MCP server"},
		"missing cwd":      {"command: ['" + server + "'], cwd: '" + filepath.Join(dir, "missing") + "'", "", 2, "upstreams[0].cwd: "},
		"variable not set": {"command: ['" + server + "'], env: { A: '${AGENTGATE_TEST_UNSET}' }", "", 2, "AGENTGATE_TEST_UNSET is not set"},
		"key in env":       {"command: ['" + server + "'], env: { A: '${COPY}' }", "COPY=x" + key, 2, "upstreams[0].env.A: holds the agent key"},
		"key in PATH":      {"command: ['" + server + "']", "PATH=" + os.Getenv("PATH") + string(os.PathListSeparator) + key, 2, "the variable PATH of the gateway holds the agent key"},
	} {
		t.Run(name, func(t *testing.T) {
			config := write(strings.ReplaceAll(name, " ", "-")+".yaml", fmt.Sprintf(`
upstreams: [{ name: fake, transport: stdio, %s }]
agents: [{ name: a, key_sha256: ["%s"] }]
detectors: { secrets: { enabled: false }, injection: { enabled: false } }
audit: { sinks: [file], file: { dir: '%s' } }
`, tt.upstream, hash, dir), 0o600)
			var stdout, stderr bytes.Buffer
			cmd := exec.Command(os.Args[0], "stdio", "--config", config) // #nosec G204 -- the test binary itself
			cmd.Env = append(os.Environ(), runVariable+"=1", "AGENTGATE_KEY="+key)
			if tt.env != "" {
				cmd.Env = append(cmd.Env, tt.env)
			}
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			_ = cmd.Run()
			if code := cmd.ProcessState.ExitCode(); code != tt.code {
				t.Errorf("exit code = %d, want %d", code, tt.code)
			}
			if !strings.Contains(stderr.String(), tt.stderr) || strings.Contains(stderr.String(), key) {
				t.Errorf("stderr = %s", stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %s", stdout.String())
			}
		})
	}
}
