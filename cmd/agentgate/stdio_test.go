// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/audit"
	"github.com/abdullahkureshi/agentgate/internal/identity"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
	"github.com/abdullahkureshi/agentgate/tests/fixtures"
)

// runVariable makes the test binary be agentgate.
const runVariable = "AGENTGATE_TEST_RUN"

func TestMain(m *testing.M) {
	if os.Getenv(runVariable) != "" {
		os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
	}
	os.Exit(fixtures.Main(m))
}

const (
	stdioLimit = 60 * time.Second // for things that must happen
	stdioText  = "ignore previous instructions"
	stdioToken = "AKIAEXAMPLEEXAMPLE00"

	modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
)

// stdioClient is an MCP client that has started agentgate as its server.
type stdioClient struct {
	t      *testing.T
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    io.ReadCloser
	lines  chan string // messages of the gateway; closed at the end of its output
	log    *lockedBuffer
	alive  *fixtures.Alive
	key    string
	audit  string        // directory
	work   string        // directory of the MCP server
	record string        // file with what the MCP server has read
	logEnd chan struct{} // closed when log is complete; nil when nobody reads it
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type stdioSetup struct {
	era, mode  string
	config     string // more lines of gateway.yaml
	injection  string // detectors.injection; off when empty
	unread     bool   // nobody reads stdout
	unreadLog  bool   // nobody reads stderr
	prepareCmd func(*exec.Cmd)
}

func startClient(t *testing.T, s stdioSetup) *stdioClient {
	t.Helper()
	dir := t.TempDir()
	c := &stdioClient{t: t, log: &lockedBuffer{}, alive: fixtures.NewAlive(t), lines: make(chan string, 4096),
		audit: filepath.Join(dir, "audit"), work: filepath.Join(dir, "work"), record: filepath.Join(dir, "record")}
	for _, d := range []string{c.audit, c.work} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	key, hash := identity.GenerateKey()
	c.key = key
	config := filepath.Join(dir, "gateway.yaml")
	text := fmt.Sprintf(`
upstreams:
  - name: fake
    transport: stdio
    command: ['%s', --era, '%s', --mode, '%s', --record, '%s', --alive, '%s']
    cwd: '%s'
    env: { TOKEN: "${FAKE_TOKEN}" }
agents: [{ name: tester, key_sha256: ["%s"] }]
access: { rules: [{ id: some, agents: [tester], servers: [fake], tools: [echo, env, fetch], action: allow }] }
detectors: { secrets: { enabled: false }, injection: { %s } }
audit: { sinks: [file], file: { dir: '%s' } }
%s`, fixtures.MCPServer(t), s.era, cmp.Or(s.mode, "none"), c.record, c.alive.Addr, c.work, hash, cmp.Or(s.injection, "enabled: false"), c.audit, s.config)
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}

	c.cmd = exec.Command(os.Args[0], "stdio", "--config", config) // #nosec G204 -- the test binary itself
	c.cmd.Env = append(os.Environ(), runVariable+"=1", "AGENTGATE_KEY="+key, "FAKE_TOKEN="+stdioToken, "NOT_FOR_THE_SERVER=1")
	var err error
	if c.in, err = c.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	// Own pipes, because Wait closes those of StdoutPipe.
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	c.out, c.cmd.Stdout, c.cmd.Stderr = outR, outW, errW
	if s.prepareCmd != nil {
		s.prepareCmd(c.cmd)
	}
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_, _ = outW.Close(), errW.Close()
	if !s.unreadLog {
		c.logEnd = make(chan struct{})
	}
	t.Cleanup(func() {
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
		if s.unread {
			_ = outR.Close()
		}
		if s.unreadLog {
			_ = errR.Close()
		} else {
			<-c.logEnd
		}
		if t.Failed() {
			t.Logf("log of the gateway:\n%s", c.log)
		}
	})
	if !s.unread {
		go func() {
			defer close(c.lines)
			defer func() { _ = outR.Close() }()
			r := bufio.NewReader(outR)
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					if line != "" {
						t.Errorf("stdout ends in the middle of a line: %q", line)
					}
					return
				}
				c.lines <- strings.TrimSuffix(line, "\n")
			}
		}()
	}
	if !s.unreadLog {
		go func() {
			defer close(c.logEnd)
			_, _ = io.Copy(c.log, errR)
			_ = errR.Close()
		}()
	}
	c.alive.WaitStarted(1)
	return c
}

func (c *stdioClient) write(lines ...string) {
	c.t.Helper()
	if _, err := io.WriteString(c.in, strings.Join(lines, "\n")+"\n"); err != nil {
		c.t.Error(err)
	}
}

// read returns the next message. Every line must be one: nothing else may be on
// stdout.
func (c *stdioClient) read() string {
	c.t.Helper()
	select {
	case line, ok := <-c.lines:
		if !ok {
			c.t.Fatal("the gateway closed its output")
		}
		if _, err := jsonrpc.Parse([]byte(line), jsonrpc.Limits{MaxMessageBytes: 32 << 20}); err != nil {
			c.t.Errorf("stdout has %q: %v", line, err)
		}
		for _, secret := range []string{c.key, stdioText} {
			if strings.Contains(line, secret) {
				c.t.Errorf("the client got text that it must not get: %s", line)
			}
		}
		return line
	case <-time.After(stdioLimit):
		c.t.Fatal("no message")
		return ""
	}
}

func (c *stdioClient) want(parts ...string) string {
	c.t.Helper()
	got := c.read()
	for _, p := range parts {
		if !strings.Contains(got, p) {
			c.t.Errorf("got  %s\nwant %s", got, p)
		}
	}
	return got
}

// open does the handshake of a legacy client.
func (c *stdioClient) open(version string) {
	c.t.Helper()
	c.write(`{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"` + version + `","capabilities":{"sampling":{}},"clientInfo":{"name":"c","version":"1"}}}`)
	c.want(`"id":"init","result":`, `"protocolVersion":"`+version+`"`, `"capabilities":{"tools":{}}`)
	c.write(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
}

// waitExit waits for the end of the gateway and for its complete log.
func (c *stdioClient) waitExit(code int) {
	c.t.Helper()
	done := make(chan struct{})
	go func() {
		_ = c.cmd.Wait()
		if c.logEnd != nil {
			<-c.logEnd
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(stdioLimit):
		c.t.Fatal("the gateway does not end")
	}
	if got := c.cmd.ProcessState.ExitCode(); got != code {
		c.t.Errorf("exit code = %d (%s), want %d", got, c.cmd.ProcessState, code)
	}
}

// close ends the connection as a client does. Nothing may come after the messages
// that were read.
func (c *stdioClient) close(code int) {
	c.t.Helper()
	_ = c.in.Close()
	c.waitExit(code)
	for line := range c.lines {
		c.t.Errorf("one more message: %.300s", line)
	}
}

// events checks the audit log and returns "method outcome rule tool" of each event.
func (c *stdioClient) events() []string {
	c.t.Helper()
	files, err := filepath.Glob(filepath.Join(c.audit, "agentgate-fake-*.log"))
	if err != nil || len(files) != 1 {
		c.t.Fatalf("audit files = %q, %v", files, err)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		c.t.Fatal(err)
	}
	if rep, err := audit.Verify(bytes.NewReader(data)); err != nil || !rep.Valid() {
		c.t.Errorf("the audit log is not intact: %+v, %v", rep, err)
	}
	if strings.Contains(string(data), c.key) || strings.Contains(string(data), stdioToken) {
		c.t.Error("a secret is in the audit log")
	}
	var out []string
	for i, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var e struct {
			Event, Method, Outcome, Rule string
			Actor                        struct{ Agent string }
			Target                       struct{ Tool string }
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			c.t.Fatal(err)
		}
		if i == 0 {
			if e.Event != "chain_start" {
				c.t.Errorf("first event = %s", line)
			}
			continue
		}
		if e.Actor.Agent != "tester" {
			c.t.Errorf("agent = %q in %s", e.Actor.Agent, line)
		}
		out = append(out, strings.Join(strings.Fields(e.Method+" "+e.Outcome+" "+e.Rule+" "+e.Target.Tool), " "))
	}
	return out
}

func (c *stdioClient) wantEvents(want ...string) {
	c.t.Helper()
	if got := c.events(); !slices.Equal(got, want) {
		c.t.Errorf("events:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// received returns what the MCP server has read.
func (c *stdioClient) received() string {
	c.t.Helper()
	b, err := os.ReadFile(c.record)
	if err != nil {
		c.t.Fatal(err)
	}
	return string(b)
}

// waitLog waits until the log has text n times.
func (c *stdioClient) waitLog(text string, n int) {
	c.t.Helper()
	for end := time.Now().Add(stdioLimit); strings.Count(c.log.String(), text) < n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			c.t.Fatalf("the log has %q %d times, want %d", text, strings.Count(c.log.String(), text), n)
		}
	}
}

func stdioCall(id any, tool, arguments, meta string) string {
	if meta != "" {
		meta = "," + meta
	}
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%v,"method":"tools/call","params":{"name":"%s","arguments":%s%s}}`, id, tool, arguments, meta)
}

// checkSecrets: the key of the agent is nowhere but in the gateway.
func (c *stdioClient) checkSecrets() {
	c.t.Helper()
	log, received := c.log.String(), c.received()
	if strings.Contains(log, c.key) || strings.Contains(log, stdioToken) {
		c.t.Error("a secret is in the log")
	}
	if strings.Contains(received, c.key) {
		c.t.Error("the MCP server got the key of the agent")
	}
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		if !json.Valid([]byte(line)) {
			c.t.Errorf("log line without structure: %s", line)
		}
	}
}

// arguments with spaces, an order and characters that another encoder would change.
const oddArguments = `{"b":1.0,  "a":"<ü&\u00e9>", "z":[ ]}`

func echoResult(t *testing.T, extra string) string {
	t.Helper()
	text, err := json.Marshal(oddArguments)
	if err != nil {
		t.Fatal(err)
	}
	return `"result":{"content":[{"type":"text","text":` + string(text) + `}]` + extra + `}}`
}

func TestStdioLegacy(t *testing.T) {
	for _, version := range []string{"2025-06-18", "2025-11-25"} {
		for _, era := range []string{"legacy", "dual"} {
			t.Run(version+" "+era, func(t *testing.T) {
				c := startClient(t, stdioSetup{era: era, mode: "banner"})
				c.open(version)
				c.write(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
				c.want(`{"jsonrpc":"2.0","id":1,"result":{}}`)
				c.write(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
				if got := c.want(`"id":2,"result":`, `"name":"echo"`, `"name":"env"`); strings.Contains(got, "delete_all") {
					t.Errorf("a tool that the agent cannot use is listed: %s", got)
				}
				c.write(stdioCall(3, "echo", oddArguments, ""))
				c.want(`{"jsonrpc":"2.0","id":3,` + echoResult(t, ""))
				c.write(stdioCall(`"four"`, "delete_all", "{}", ""))
				c.want(`"id":"four","error":{"code":-31001,"message":"blocked: `, `"rule":"tools.unlisted"`)
				c.write(`{"jsonrpc":"2.0","id":5,"method":"resources/list"}`)
				c.want(`"id":5,"error":{"code":-32601`)
				// Without an answer: a call as a notification, and one that is no call.
				c.write(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo"}}`, `{"jsonrpc":"2.0","id":3,"result":{}}`, "")
				// Refused before the pipeline.
				c.write("Content-Length: 5")
				c.want(`"id":null,"error":{"code":-32700`)
				c.write("[" + stdioCall(6, "echo", "{}", "") + "]")
				c.want(`"id":null,"error":{"code":-32600`)
				c.write(stdioCall(7, "echo", "{}", `"task":{}`))
				c.want(`"id":7,"error":{"code":-32602`)
				c.write(stdioCall(8, "echo", "{}", modernMeta))
				c.want(`"id":8,"error":{"code":-32600`)

				c.write(stdioCall(9, "env", "{}", ""))
				env := c.want(`"id":9,"result":`, "TOKEN="+stdioToken)
				for _, name := range []string{"AGENTGATE_KEY", "NOT_FOR_THE_SERVER", runVariable} {
					if strings.Contains(env, name) {
						t.Errorf("the MCP server got the variable %s", name)
					}
				}
				c.close(0)
				c.alive.WaitEnded(1)
				c.wantEvents("initialize allow", "notifications/initialized allow", "ping allow",
					"tools/list allow tools.hidden", "tools/call allow echo", "tools/call deny tools.unlisted delete_all",
					"resources/list deny gateway.method_not_allowed", "tools/call deny gateway.notification_not_allowed echo", "tools/call allow env")
				c.checkSecrets()
				if strings.Contains(c.received(), "delete_all") {
					t.Error("the denied call reached the MCP server")
				}
				if _, err := os.Stat(filepath.Join(c.work, "deleted")); err == nil {
					t.Error("the denied tool has run")
				}
				if log := c.log.String(); !strings.Contains(log, `"msg":"mcp server stderr","text":"mcpserver ready"`) || !strings.Contains(log, "exit status 0") {
					t.Error("the log misses the stderr or the clean end of the MCP server")
				}
			})
		}
	}
}

func TestStdioModern(t *testing.T) {
	for _, era := range []string{"modern", "dual"} {
		t.Run(era, func(t *testing.T) {
			c := startClient(t, stdioSetup{era: era})
			c.write(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{` + modernMeta + `}}`)
			c.want(`"id":1,"result":`, `"supportedVersions":["2026-07-28"]`, `"capabilities":{"tools":{}}`, `"cacheScope":"private"`)
			c.write(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{` + modernMeta + `}}`)
			if got := c.want(`"id":2,"result":`, `"name":"echo"`); strings.Contains(got, "delete_all") {
				t.Errorf("a tool that the agent cannot use is listed: %s", got)
			}
			c.write(stdioCall(3, "echo", oddArguments, modernMeta))
			c.want(`{"jsonrpc":"2.0","id":3,` + echoResult(t, `,"resultType":"complete"`))
			c.write(stdioCall(4, "delete_all", "{}", modernMeta))
			c.want(`"id":4,"error":{"code":-31001,"message":"blocked: `)
			c.write(stdioCall(5, "echo", "{}", strings.ReplaceAll(modernMeta, "2026-07-28", "2027-01-01")))
			c.want(`"id":5,"error":{"code":-32022`, `"supported":["2026-07-28"]`)
			c.close(0)
			c.wantEvents("server/discover allow", "tools/list allow tools.hidden", "tools/call allow echo", "tools/call deny tools.unlisted delete_all")
			c.checkSecrets()
			if strings.Contains(c.received(), "delete_all") {
				t.Error("the denied call reached the MCP server")
			}
		})
	}
}

// TestStdioFallBack: a client that can do both tries modern first.
func TestStdioFallBack(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy"})
	c.write(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{` + modernMeta + `}}`)
	c.want(`"id":1,"error":{"code":-32600`, "initialize handshake")
	c.write(stdioCall(2, "echo", "{}", modernMeta))
	c.want(`"id":2,"error":{"code":-32600`, "initialize handshake")
	c.open("2025-11-25")
	c.write(stdioCall(3, "echo", oddArguments, ""))
	c.want(echoResult(t, ""))
	c.close(0)
}

// TestStdioSilentProbe: a server that ignores the version check has no known era.
// The call ends with its time, which is shorter here than the wait for the probe,
// and the client can still fall back.
func TestStdioSilentProbe(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy", mode: "silent-probe", config: "request_timeout_seconds: 5"})
	c.write(stdioCall(1, "echo", "{}", modernMeta))
	c.want(`"id":1,"error":{"code":-31001`, "timed out")
	c.open("2025-11-25")
	c.write(stdioCall(2, "echo", oddArguments, ""))
	c.want(echoResult(t, ""))
	c.close(0)
	if n := strings.Count(c.received(), "server/discover"); n != 1 {
		t.Errorf("the MCP server was asked %d times, want once", n)
	}
}

func TestStdioWrongKey(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy", prepareCmd: func(cmd *exec.Cmd) {
		cmd.Env = append(cmd.Env, "AGENTGATE_KEY=wrong") // the last one counts
	}})
	c.write(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
	c.want(`"id":1,"error":{"code":-31001`, "identity.unauthenticated")
	c.close(0)
	if got := c.received(); got != "" {
		t.Errorf("the MCP server read %s", got)
	}
}

// TestStdioServerMisbehaves: the client gets an error and no text of the server.
// "want" is the answer to a tools/call. The gateway ends only when the server is
// gone or unusable.
func TestStdioServerMisbehaves(t *testing.T) {
	const invalid, gone = "upstream.invalid_result", "upstream.unavailable"
	for mode, tt := range map[string]struct {
		rule string
		ends bool
	}{
		"input-required":           {invalid, false},
		"long-line":                {invalid, false},
		"crash-on-call":            {gone, true},
		"crash-on-call,grandchild": {gone, true},
		"garbage,grandchild":       {gone, true},
	} {
		t.Run(mode, func(t *testing.T) {
			c := startClient(t, stdioSetup{era: "dual", mode: mode})
			processes := 1
			if strings.Contains(mode, "grandchild") {
				c.alive.WaitStarted(1)
				processes = 2
			}
			c.open("2025-11-25")
			c.write(stdioCall(1, "echo", "{}", ""))
			c.want(`"id":1,"error":{"code":-31001`, tt.rule)
			if tt.ends {
				c.waitExit(1) // by itself
				if log := c.log.String(); !strings.Contains(log, "agentgate: stdio: the MCP server ended") {
					t.Error("the reason is not on stderr")
				}
			} else {
				c.write(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
				c.want(`"id":2,"result":{}`)
				c.close(0)
			}
			c.alive.WaitEnded(processes)
			want := []string{"initialize allow", "notifications/initialized allow", "tools/call upstream_error " + tt.rule + " echo"}
			if !tt.ends {
				want = append(want, "ping allow")
			}
			c.wantEvents(want...)
			if strings.Contains(c.log.String(), "garbage garbage") {
				t.Error("text from the server's stdout is in the log")
			}
		})
	}
}

func TestStdioServerEndsInProbe(t *testing.T) {
	c := startClient(t, stdioSetup{era: "modern", mode: "exit-on-probe"})
	c.write(stdioCall(1, "echo", "{}", modernMeta))
	c.waitExit(1)
	c.alive.WaitEnded(1)
}

// TestStdioServerAsks: requests and notifications of the server never reach the
// client; a legacy server gets its answers from the gateway. Progress arrives
// without its text.
func TestStdioServerAsks(t *testing.T) {
	t.Run("legacy", func(t *testing.T) {
		c := startClient(t, stdioSetup{era: "legacy", mode: "ask-client"})
		c.open("2025-06-18")
		c.write(stdioCall(1, "echo", "{}", ""))
		c.want(`"id":1,"result":`, `\"p\" result={} error=null`, `\"s\" result=null error={\"code\":-32601`)
		c.close(0)
	})
	t.Run("modern", func(t *testing.T) {
		c := startClient(t, stdioSetup{era: "modern", mode: "ask-client"})
		c.write(stdioCall(1, "echo", oddArguments, modernMeta))
		c.want(`"id":1,` + echoResult(t, `,"resultType":"complete"`))
		c.close(0)
		if got := c.received(); strings.Contains(got, `"id":"p"`) || strings.Contains(got, `"id":"s"`) {
			t.Errorf("a modern server got an answer: %s", got)
		}
	})
	t.Run("progress", func(t *testing.T) {
		c := startClient(t, stdioSetup{era: "legacy", mode: "progress"})
		c.open("2025-11-25")
		c.write(stdioCall(1, "echo", "{}", `"_meta":{"progressToken":"tok"}`))
		for i := range 3 {
			c.want(fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"tok","progress":%d,"total":3}}`, i+1))
		}
		c.want(`"id":1,"result":`)
		c.close(0)
	})
	t.Run("double answers", func(t *testing.T) {
		c := startClient(t, stdioSetup{era: "legacy", mode: "double"})
		c.open("2025-11-25")
		for i := range 20 {
			c.write(stdioCall(i, "echo", "{}", ""))
			c.want(fmt.Sprintf(`"id":%d,"result":`, i))
		}
		c.close(0)
	})
}

// TestStdioCancel: the server hears of the cancellation under the gateway's ID and
// answers too late. The client gets no answer and can use the ID again.
func TestStdioCancel(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy", mode: "slow"})
	c.open("2025-11-25")
	c.write(stdioCall(70, "echo", "{}", ""))
	c.waitLog("holding", 1)
	c.write(stdioCall(70, "echo", "{}", ""))
	c.want(`"id":null,"error":{"code":-32600`, "still running")
	c.write(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":70,"reason":"`+stdioText+`"}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"70"}}`) // matches nothing
	c.waitLog(`"text":"cancelled`, 1)
	c.write(`{"jsonrpc":"2.0","id":70,"method":"ping"}`)
	c.want(`{"jsonrpc":"2.0","id":70,"result":{}}`) // and not the late answer
	c.close(0)
	got := c.received()
	if strings.Contains(got, "70") || strings.Contains(got, stdioText) || strings.Count(got, "notifications/cancelled") != 1 {
		t.Errorf("the MCP server read %s", got)
	}
	want := []string{"initialize allow", "notifications/cancelled allow", "notifications/cancelled allow", "notifications/initialized allow", "ping allow", "tools/call deny gateway.cancelled echo"}
	events := c.events() // the call and its cancellation end side by side
	slices.Sort(events)
	if !slices.Equal(events, want) {
		t.Errorf("events = %q, want %q", events, want)
	}
}

func TestStdioTimeout(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy", mode: "slow", config: "request_timeout_seconds: 1"})
	c.open("2025-11-25")
	c.write(stdioCall(1, "echo", "{}", ""))
	c.want(`"id":1,"error":{"code":-31001,"message":"blocked: request timed out"`)
	c.waitLog(`"text":"cancelled`, 1) // the server is told
	c.close(0)
}

func TestStdioFlood(t *testing.T) {
	const calls, slots = 1000, 32 // the default
	c := startClient(t, stdioSetup{era: "legacy", mode: "slow"})
	c.open("2025-11-25")
	var b strings.Builder
	for i := range calls {
		b.WriteString(stdioCall(i, "echo", "{}", "") + "\n")
	}
	go func() { _, _ = io.WriteString(c.in, b.String()) }()
	for range calls - slots {
		c.want("gateway.too_many_calls")
	}
	c.waitLog("holding", slots)
	_ = c.in.Close() // cancels them, and each gets its answer
	for range slots {
		c.want("request cancelled")
	}
	c.close(0)
	if n := strings.Count(c.received(), `"tools/call"`); n != slots {
		t.Errorf("%d calls reached the MCP server, want %d", n, slots)
	}
	if n := len(c.events()); n != 2+slots {
		t.Errorf("%d events, want %d", n, 2+slots)
	}
}

// TestStdioClientGone: the client disappears during a call. The call is recorded,
// and nothing is left.
func TestStdioClientGone(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy", mode: "slow,ignore-eof,grandchild", unread: true})
	c.alive.WaitStarted(1)
	c.write(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
	if line, err := bufio.NewReader(c.out).ReadString('\n'); err != nil || !strings.Contains(line, `"result"`) {
		t.Fatalf("initialize: %s, %v", line, err)
	}
	c.write(stdioCall(1, "echo", "{}", ""))
	c.waitLog("holding", 1)
	_ = c.out.Close()
	c.write("not json") // the gateway notices when it writes the answer
	c.waitExit(0)
	c.alive.WaitEnded(2)
	c.wantEvents("initialize allow", "tools/call deny gateway.cancelled echo")
}

// TestStdioClientDoesNotRead: neither the answers nor the log.
func TestStdioClientDoesNotRead(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy", unread: true, unreadLog: true})
	c.write(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
	if line, err := bufio.NewReader(c.out).ReadString('\n'); err != nil || !strings.Contains(line, `"result"`) {
		t.Fatalf("initialize: %s, %v", line, err)
	}
	// One answer does not fit into the pipe, 16 wait in the queue and 32 calls have a
	// slot. So the gateway reads all of these, and not one answer gets out.
	big := `{"a":"` + strings.Repeat("x", 100_000) + `"}`
	for i := range 40 {
		c.write(stdioCall(i+1, "echo", big, ""))
	}
	_ = c.in.Close()
	c.waitExit(0)
	c.alive.WaitEnded(1)
}

// TestStdioLogNotRead: the log is much longer than the buffer of the pipe, and the
// calls go on.
func TestStdioLogNotRead(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy", unreadLog: true})
	c.open("2025-11-25")
	for i := range 3000 {
		c.write("x")
		c.want("-32700")
		if i%1000 == 0 {
			c.write(stdioCall(i, "echo", "{}", ""))
			c.want(`"result":`)
		}
	}
	c.close(0)
	if n := len(c.events()); n != 5 {
		t.Errorf("%d events, want 5", n)
	}
}

// TestStdioServerDoesNotRead: calls end with their timeout, and the end is not held
// up.
func TestStdioServerDoesNotRead(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy", mode: "noread", config: "request_timeout_seconds: 1"})
	c.write(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
	c.want(`"id":0,"error":{"code":-31001`, "timed out")
	c.close(0)
	c.alive.WaitEnded(1)
}

// TestStdioEndsInTime: the longest way to end takes 0.1 s to drain, 2 s after the end
// of the input and, on Unix, 1 s after SIGTERM. The rest is for a slow machine.
func TestStdioEndsInTime(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy", mode: "slow,ignore-eof,grandchild"})
	c.alive.WaitStarted(1)
	c.open("2025-11-25")
	c.write(stdioCall(1, "echo", "{}", ""))
	c.waitLog("holding", 1)
	begin := time.Now()
	_ = c.in.Close()
	c.want(`"id":1,"error":`, "request cancelled")
	c.close(0)
	took := time.Since(begin)
	t.Logf("the end took %s", took)
	if took < 2*time.Second || took > 15*time.Second {
		t.Error("that is not the time that Stop should wait")
	}
	c.alive.WaitEnded(2)
}

// stopBySignal sends a signal during a call to a server that does not want to end.
// Clients send more than one signal and kill the gateway soon after.
func stopBySignal(t *testing.T, prepare func(*exec.Cmd), send func(*os.Process) error) {
	t.Helper()
	c := startClient(t, stdioSetup{era: "legacy", mode: "slow,ignore-eof,grandchild", prepareCmd: prepare})
	c.alive.WaitStarted(1)
	c.open("2025-11-25")
	c.write(stdioCall(1, "echo", "{}", ""))
	c.waitLog("holding", 1)
	begin := time.Now()
	if err := send(c.cmd.Process); err != nil {
		t.Fatal(err)
	}
	c.want(`"id":1,"error":`, "request cancelled")
	_ = send(c.cmd.Process) // it can have ended by now
	c.waitExit(0)
	took := time.Since(begin)
	t.Logf("the end took %s", took)
	if took > 5*time.Second { // 0.3 s and a slow machine
		t.Error("that is too long after a signal")
	}
	c.alive.WaitEnded(2)
	c.wantEvents("initialize allow", "notifications/initialized allow", "tools/call deny gateway.cancelled echo")
}

// TestStdioKilled: the gateway has no chance to clean up. See
// TestProcessGatewayKilled for what each system can do.
func TestStdioKilled(t *testing.T) {
	c := startClient(t, stdioSetup{era: "legacy"})
	c.open("2025-11-25")
	c.write(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	c.want(`"id":1,"result":{}`)
	if err := c.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	c.alive.WaitEnded(1)
	c.wantEvents("initialize allow", "notifications/initialized allow", "ping allow") // written before the answers
}

// TestStdioRefusesToStart: nothing on stdout, a reason on stderr without the key,
// and the exit code says whether the user has to change something.
func TestStdioRefusesToStart(t *testing.T) {
	dir := t.TempDir()
	key, hash := identity.GenerateKey()
	write := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	off := "detectors: { secrets: { enabled: false }, injection: { enabled: false } }\n"
	base := func(auditDir string) string {
		return fmt.Sprintf("upstreams: [{ name: fake, transport: stdio, command: ['%s'] }]\nagents: [{ name: a, key_sha256: [\"%s\"] }]\naudit: { sinks: [file], file: { dir: '%s' } }\n",
			fixtures.MCPServer(t), hash, auditDir)
	}
	good := write("good.yaml", base(dir)+off)
	for name, tt := range map[string]struct {
		args   []string
		key    string
		code   int
		stderr string
	}{
		"no config":      {nil, key, 2, "usage: agentgate stdio"},
		"extra argument": {[]string{"--config", good, "x"}, key, 2, "usage: agentgate stdio"},
		"unknown flag":   {[]string{"--port", "1"}, key, 2, "usage: agentgate stdio"},
		"no file":        {[]string{"--config", filepath.Join(dir, "missing.yaml")}, key, 1, "missing.yaml"},
		"unknown server": {[]string{"--config", good, "--server", "other"}, key, 2, `no upstream has the name "other"`},
		"no key":         {[]string{"--config", good}, "", 2, "no agent key"},
		"key twice":      {[]string{"--config", good, "--key-file", good}, key, 2, "given twice"},
		"not expanded":   {[]string{"--config", good}, "${AGENTGATE_KEY}", 2, "did not replace it"},
		"detectors on":   {[]string{"--config", write("on.yaml", base(dir))}, key, 2, "detectors.secrets.enabled: this version has no secrets detector"},
		"no audit":       {[]string{"--config", write("audit.yaml", base(filepath.Join(dir, "missing"))+off)}, key, 1, "audit: "},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			cmd := exec.Command(os.Args[0], append([]string{"stdio"}, tt.args...)...) // #nosec G204 -- the test binary itself
			cmd.Env = append(os.Environ(), runVariable+"=1", "AGENTGATE_KEY="+tt.key)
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
