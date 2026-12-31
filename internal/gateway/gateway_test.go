// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/audit"
	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/identity"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/stdio"
	"github.com/abdullahkureshi/agentgate/tests/fixtures"
)

func TestMain(m *testing.M) { os.Exit(fixtures.Main(m)) }

const (
	waitLimit = 60 * time.Second
	fakeToken = "AKIAEXAMPLEEXAMPLE00"
)

func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

func writeFile(t *testing.T, name, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// setup is a gateway.yaml with the fake server and the options to run it.
type setup struct {
	key, auditDir string
	stdout        *io.PipeReader
	stdoutEnd     *io.PipeWriter
	stdin         *io.PipeWriter
	stderr        *buffer
	options       StdioOptions
}

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *buffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *buffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newSetup(t *testing.T, args, extra string) *setup {
	t.Helper()
	t.Setenv("FAKE_TOKEN", fakeToken) // config reads the environment of the process
	key, hash := identity.GenerateKey()
	s := &setup{key: key, auditDir: t.TempDir(), stderr: &buffer{}}
	path := writeFile(t, "gateway.yaml", fmt.Sprintf(`
upstreams: [{ name: fake, transport: stdio, command: ['%s'%s], env: { TOKEN: "${FAKE_TOKEN}" } }]
agents: [{ name: tester, key_sha256: ["%s"] }]
access: { rules: [{ id: some, agents: ["*"], servers: [fake], tools: [echo], action: allow }] }
detectors: { secrets: { enabled: false }, injection: { enabled: false } }
audit: { sinks: [file], file: { dir: '%s' } }
%s`, fixtures.MCPServer(t), args, hash, s.auditDir, extra))
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	s.stdin, s.stdout, s.stdoutEnd = inW, outR, outW
	t.Cleanup(func() { _, _ = inW.Close(), outR.Close() })
	s.options = StdioOptions{
		Config: path, Version: "v1-test", Stdin: inR, Stdout: outW, Stderr: s.stderr,
		Environ: append(os.Environ(), "AGENTGATE_KEY="+key),
	}
	return s
}

func wait(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(waitLimit):
		t.Fatal("RunStdio does not end")
		return nil
	}
}

func (s *setup) run(ctx context.Context) <-chan error {
	done := make(chan error, 1)
	go func() {
		err := RunStdio(ctx, s.options)
		_ = s.stdoutEnd.Close() // or a test that reads would hang
		done <- err
	}()
	return done
}

func TestRunStdio(t *testing.T) {
	for _, mode := range []string{"enforce", "shadow"} {
		t.Run(mode, func(t *testing.T) {
			s := newSetup(t, "", "mode: "+mode)
			done := s.run(context.Background())
			out := bufio.NewReader(s.stdout)
			for _, m := range [][2]string{
				{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`, `"id":1,"result":`},
				{`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{}}}`, `"id":2,"result":`},
				{`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"other","arguments":{}}}`, map[string]string{"enforce": "tools.unlisted", "shadow": "upstream error -32602"}[mode]},
			} {
				if _, err := io.WriteString(s.stdin, m[0]+"\n"); err != nil {
					t.Fatal(err)
				}
				if got, err := out.ReadString('\n'); err != nil || !strings.Contains(got, m[1]) {
					t.Errorf("got %s, %v, want %s", got, err, m[1])
				}
			}
			_ = s.stdin.Close()
			if err := wait(t, done); err != nil {
				t.Errorf("RunStdio = %v", err)
			}
			files, err := filepath.Glob(filepath.Join(s.auditDir, "agentgate-fake-*Z-*.log"))
			if err != nil || len(files) != 1 {
				t.Fatalf("audit files = %q, %v", files, err)
			}
			data, err := os.ReadFile(files[0])
			if err != nil {
				t.Fatal(err)
			}
			if rep, err := audit.Verify(bytes.NewReader(data)); err != nil || !rep.Valid() || rep.Events != 4 {
				t.Errorf("audit log: %+v, %v", rep, err)
			}
			for _, want := range []string{`"gateway_version":"v1-test"`, `"mode":"` + mode + `"`} {
				if !strings.Contains(string(data), want) {
					t.Errorf("the audit log has no %s", want)
				}
			}
			log := s.stderr.String()
			// Not the directory of the client.
			directory, err := json.Marshal(filepath.Dir(s.options.Config))
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{`"directory":` + string(directory), `"msg":"gateway started"`, `"TOKEN"`, "no detector is on", `"audit_file"`} {
				if !strings.Contains(log, want) {
					t.Errorf("the log has no %s:\n%s", want, log)
				}
			}
			if strings.Contains(log, s.key) || strings.Contains(log, fakeToken) {
				t.Error("a secret is in the log")
			}
			if strings.Contains(log, "shadow mode") != (mode == "shadow") {
				t.Errorf("warning about shadow mode in mode %s", mode)
			}
		})
	}
}

func TestRunStdioEnds(t *testing.T) {
	t.Run("server", func(t *testing.T) {
		s := newSetup(t, `, --mode, "crash-on-call"`, "")
		done := s.run(context.Background())
		out := bufio.NewReader(s.stdout)
		for _, m := range [][2]string{
			{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`, `"result":`},
			{`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}`, "upstream.unavailable"},
		} {
			if _, err := io.WriteString(s.stdin, m[0]+"\n"); err != nil {
				t.Fatal(err)
			}
			if got, err := out.ReadString('\n'); err != nil || !strings.Contains(got, m[1]) {
				t.Errorf("got %s, %v, want %s", got, err, m[1])
			}
		}
		if err := wait(t, done); !errors.Is(err, stdio.ErrServerEnded) {
			t.Errorf("RunStdio = %v", err)
		}
	})
	t.Run("server that stops reading", func(t *testing.T) {
		s := newSetup(t, `, --mode, "stop-reading"`, "request_timeout_seconds: 3")
		s.options.margin = time.Millisecond
		done := s.run(context.Background())
		out := bufio.NewReader(s.stdout)
		for _, m := range [][2]string{
			{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`, `"result":`},
			// It does not fit into the pipe.
			{`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"a":"` + strings.Repeat("x", 300_000) + `"}}}`, `"id":2,"error":`},
		} {
			if _, err := io.WriteString(s.stdin, m[0]+"\n"); err != nil {
				t.Fatal(err)
			}
			if got, err := out.ReadString('\n'); err != nil || !strings.Contains(got, m[1]) {
				t.Errorf("got %s, %v, want %s", got, err, m[1])
			}
		}
		if err := wait(t, done); !errors.Is(err, stdio.ErrServerEnded) {
			t.Errorf("RunStdio = %v", err)
		}
		if !strings.Contains(s.stderr.String(), "it does not read") {
			t.Errorf("the log misses the reason:\n%s", s.stderr)
		}
	})
	t.Run("before the start", func(t *testing.T) {
		s := newSetup(t, "", "")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := wait(t, s.run(ctx)); err != nil {
			t.Errorf("RunStdio = %v", err)
		}
		if strings.Contains(s.stderr.String(), "gateway started") {
			t.Error("the server was started")
		}
	})
}

// TestRunStdioHurry: after a signal the client kills the gateway soon, so a server that
// does not end gets only the short waits. The normal ones take 2 s at least.
func TestRunStdioHurry(t *testing.T) {
	s := newSetup(t, `, --mode, "ignore-eof"`, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := s.run(ctx)
	if _, err := io.WriteString(s.stdin, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	if got, err := bufio.NewReader(s.stdout).ReadString('\n'); err != nil || !strings.Contains(got, `"result":`) {
		t.Fatalf("got %s, %v", got, err)
	}
	cancel()
	if err := wait(t, done); err != nil {
		t.Errorf("RunStdio = %v", err)
	}
	// The times in the log, so that a slow start or end of the test does not count.
	at := func(msg string) time.Time {
		for line := range strings.Lines(s.stderr.String()) {
			var entry struct {
				Time time.Time
				Msg  string
			}
			if err := json.Unmarshal([]byte(line), &entry); err == nil && entry.Msg == msg {
				return entry.Time
			}
		}
		t.Fatalf("the log has no %q:\n%s", msg, s.stderr)
		return time.Time{}
	}
	if took := at("the process of the MCP server ended").Sub(at("the connection ends")); took >= 2*time.Second {
		t.Errorf("the server had %s to end", took)
	}
}

func TestMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	clean := func() *config.Config {
		return &config.Config{
			Upstreams: []config.Upstream{{Name: "other", PinFile: "x"}, {Name: "fake"}},
			Audit:     config.Audit{Sinks: []string{"file"}, File: &config.AuditFile{Path: path}},
			// This version has it.
			Detectors: config.Detectors{Injection: config.InjectionDetector{Enabled: true, Required: true}},
		}
	}
	if got := missing(clean(), 1, discard()); len(got) != 0 {
		t.Fatalf("a configuration that works has problems: %v", got)
	}
	for want, change := range map[string]func(*config.Config){
		"detectors.secrets.enabled": func(c *config.Config) { c.Detectors.Secrets = config.SecretsDetector{Enabled: true, Required: true} },
		"detectors.pii.enabled":     func(c *config.Config) { c.Detectors.PII = config.PIIDetector{Enabled: true, Required: true} },
		"detectors.ml.enabled":      func(c *config.Config) { c.Detectors.ML = config.MLDetector{Enabled: true, Required: true} },
		"policy":                    func(c *config.Config) { c.Policy = &config.Policy{} },
		"limits.default":            func(c *config.Config) { c.Limits.Default = &config.Limit{} },
		"limits.per_agent":          func(c *config.Config) { c.Limits.PerAgent = map[string]config.Limit{"a": {}} },
		"limits.per_tool":           func(c *config.Config) { c.Limits.PerTool = map[string]config.Limit{"a": {}} },
		"approvals":                 func(c *config.Config) { c.Approvals = &config.Approvals{} },
		"upstreams[1].pin_file":     func(c *config.Config) { c.Upstreams[1].PinFile = "pins" },
		"audit.sinks[0]":            func(c *config.Config) { c.Audit = config.Audit{Sinks: []string{"stdout"}} },
		"audit.sinks[1]":            func(c *config.Config) { c.Audit.Sinks = []string{"file", "otlp"} },
		"audit.sinks[2]":            func(c *config.Config) { c.Audit.Sinks = []string{"file", "file", "syslog"} },
		"audit.file.path":           func(c *config.Config) { c.Audit.File.Path = "audit.log" },
		"audit.file.dir":            func(c *config.Config) { c.Audit.File = &config.AuditFile{Dir: "logs"} },
	} {
		c := clean()
		change(c)
		if got := missing(c, 1, discard()); len(got) != 1 || got[0].Path != want || got[0].Reason == "" {
			t.Errorf("%s: problems = %v", want, got)
		}
	}

	var log buffer
	c := clean()
	c.Detectors.PII.Enabled, c.Detectors.ML.Enabled = true, true
	if got := missing(c, 1, slog.New(slog.NewTextHandler(&log, nil))); len(got) != 0 {
		t.Errorf("optional detectors: %v", got)
	}
	if n := strings.Count(log.String(), "level=WARN"); n != 2 {
		t.Errorf("%d warnings, want 2: %s", n, &log)
	}
}

// TestStagesOrder: the filter of the tool list comes after the detectors.
func TestStagesOrder(t *testing.T) {
	on := config.InjectionDetector{Enabled: true, Required: true, Threshold: 0.8, Action: config.ActionDeny, TimeoutMS: 2000}
	for _, tt := range []struct {
		injection config.InjectionDetector
		want      []string
	}{
		{config.InjectionDetector{}, []string{"identity", "policy", "policy.filter"}},
		{on, []string{"identity", "policy", "detect.arguments", "detect.result", "policy.filter"}},
	} {
		var log buffer
		all, err := stages(&config.Config{Access: config.Access{Default: config.ActionDeny}, Detectors: config.Detectors{Injection: tt.injection}},
			slog.New(slog.NewTextHandler(&log, nil)))
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, i := range all {
			names = append(names, i.Name())
		}
		if !slices.Equal(names, tt.want) {
			t.Errorf("stages = %q, want %q", names, tt.want)
		}
		if off := strings.Contains(log.String(), "no detector is on"); off == tt.injection.Enabled {
			t.Errorf("warning without a detector = %t: %s", off, &log)
		}
	}
	// A scanner that cannot be built stops the start.
	broken := on
	broken.Threshold = 2
	if all, err := stages(&config.Config{Access: config.Access{Default: config.ActionDeny}, Detectors: config.Detectors{Injection: broken}}, discard()); err == nil || all != nil {
		t.Errorf("stages = %v, %v with a broken detector", all, err)
	}
	for _, c := range []*config.Config{{}, {Agents: []config.Agent{{}}}} {
		if _, err := stages(c, discard()); err == nil {
			t.Error("stages accepts an invalid configuration")
		}
	}
}

func TestReadKey(t *testing.T) {
	const variable = "AGENTGATE_KEY="
	file := func(text string) string { return writeFile(t, "key", text) }
	for name, tt := range map[string]struct {
		environ []string
		file    string
		key     string
		problem string // part of the error
	}{
		"variable":            {environ: []string{"A=b", variable + " key=\t"}, key: " key=\t"},
		"file":                {file: file("key"), key: "key"},
		"file with LF":        {file: file("key\n"), key: "key"},
		"file with CRLF":      {file: file("key\r\n"), key: "key"},
		"file with two lines": {file: file("key\n\n"), key: "key\n"},
		"file with CR":        {file: file(" key\r"), key: " key\r"},
		"empty variable":      {environ: []string{variable}, file: file("key"), key: "key"},
		"nothing":             {problem: "no agent key"},
		"both":                {environ: []string{variable + "secret-a"}, file: file("secret-b"), problem: "given twice"},
		"not replaced":        {environ: []string{variable + "${AGENTGATE_KEY}"}, problem: "did not replace"},
		"not replaced, file":  {file: file("${KEY}"), problem: "did not replace"},
		"empty file":          {file: file("\n"), problem: "is empty"},
		"long file":           {file: file(strings.Repeat("secret-", 1000)), problem: "more than 4096 bytes"},
		"directory":           {file: t.TempDir(), problem: "agent key: "},
	} {
		key, err := readKey(tt.environ, tt.file)
		if tt.problem == "" {
			if err != nil || key != tt.key {
				t.Errorf("%s: %q, %v", name, key, err)
			}
			continue
		}
		var setup *SetupError
		if err == nil || !strings.Contains(err.Error(), tt.problem) || strings.Contains(err.Error(), "secret-") {
			t.Errorf("%s: %q, %v", name, key, err)
		} else if !errors.As(err, &setup) && name != "directory" { // Windows cannot open one
			t.Errorf("%s: %T", name, err)
		}
	}
	var setup *SetupError
	if _, err := readKey(nil, filepath.Join(t.TempDir(), "missing")); !errors.Is(err, os.ErrNotExist) || errors.As(err, &setup) {
		t.Errorf("missing file: %v", err)
	}
	if runtime.GOOS != "windows" {
		path := file("secret-key")
		if err := os.Chmod(path, 0o640); err != nil { // #nosec G302 -- the test needs it
			t.Fatal(err)
		}
		if _, err := readKey(nil, path); !errors.As(err, &setup) || !strings.Contains(err.Error(), "mode 0640") {
			t.Errorf("file that the group can read: %v", err)
		}
	}
}

// program creates a file that the system would run.
func program(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, nil, 0o700); err != nil { // #nosec G306 -- a program
		t.Fatal(err)
	}
	return path
}

// TestFindProgram: nothing comes from the current directory, which the client
// chooses.
func TestFindProgram(t *testing.T) {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	current, installed := t.TempDir(), t.TempDir()
	t.Chdir(current)
	program(t, current, "here"+ext)
	if err := os.Mkdir("sub", 0o700); err != nil {
		t.Fatal(err)
	}
	program(t, filepath.Join(current, "sub"), "below"+ext)
	good := program(t, installed, "good"+ext)
	t.Setenv("PATH", strings.Join([]string{installed, ".", "sub"}, string(os.PathListSeparator)))

	for name, want := range map[string]string{
		"good": good, good: good, filepath.Join(installed, "good"): good,
	} {
		if got, reason := findProgram(name); reason != "" || !strings.EqualFold(got, want) {
			t.Errorf("findProgram(%q) = %q, %q", name, got, reason)
		}
	}
	bad := []string{"here", "below", "missing", "./here", "sub/below", "..", filepath.Join(installed, "missing"), installed}
	if runtime.GOOS == "windows" {
		program(t, installed, "npx.cmd")
		bad = append(bad, `.\here`, `C:here`, `\here`, "npx", "npx.cmd", filepath.Join(installed, "npx"))
	}
	for _, name := range bad {
		if got, reason := findProgram(name); reason == "" {
			t.Errorf("findProgram(%q) = %q", name, got)
		}
	}
	if runtime.GOOS == "windows" {
		if _, reason := findProgram("npx"); !strings.Contains(reason, "batch file") {
			t.Errorf("reason for a batch file: %s", reason)
		}
	}
}

func TestNewChild(t *testing.T) {
	const key = "agk_not-a-real-key"
	dir, cwd := t.TempDir(), t.TempDir()
	good := program(t, dir, "server.exe")
	t.Setenv("FAKE_TOKEN", fakeToken)
	t.Setenv("FAKE_KEY", "x"+key)
	load := func(more string) *config.Config {
		t.Helper()
		cfg, err := config.Load(writeFile(t, "gateway.yaml", "upstreams: [{ name: a, transport: stdio, command: ['"+good+"', one, 'two three']"+more+" }]"))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	environ := []string{"PATH=/bin", "HOME=/home/x", "AGENTGATE_KEY=" + key, "OTHER=1", "TMP=/tmp", "TMPDIR=/tmp"}

	c, problems := newChild(load(`, env: { TOKEN: "${FAKE_TOKEN}", PATH: "${FAKE_TOKEN}" }`), 0, dir, environ, key)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	home := []string{"HOME=/home/x", "TMPDIR=/tmp"}
	if runtime.GOOS == "windows" {
		home = []string{"TMP=/tmp"}
	}
	if want := append(home, "PATH="+fakeToken, "TOKEN="+fakeToken); !slices.Equal(c.command.Env, want) {
		t.Errorf("environment = %q, want %q", c.command.Env, want)
	}
	if !slices.Equal(c.command.Args, []string{"one", "two three"}) || c.command.Dir != dir || c.command.Path != good {
		t.Errorf("command = %+v", c.command)
	}
	if !slices.Contains(c.secrets, key) || !slices.Contains(c.secrets, fakeToken) || slices.Contains(c.variables, fakeToken) {
		t.Errorf("secrets or variables are wrong: %q", c.variables)
	}

	if c, problems := newChild(load(", cwd: '"+cwd+"'"), 0, dir, environ, key); len(problems) > 0 || c.command.Dir != cwd {
		t.Errorf("cwd: %v, %v", c.command.Dir, problems)
	}
	for want, try := range map[string]func() []config.FieldError{
		"upstreams[0].cwd": func() []config.FieldError {
			_, p := newChild(load(", cwd: '"+filepath.Join(cwd, "missing")+"'"), 0, dir, environ, key)
			return p
		},
		"upstreams[0].env.K": func() []config.FieldError {
			_, p := newChild(load(`, env: { K: "${FAKE_KEY}" }`), 0, dir, environ, key)
			return p
		},
		"upstreams[0].env": func() []config.FieldError {
			_, p := newChild(load(""), 0, dir, append(environ, "PATH=/bin/"+key), key)
			return p
		},
		"upstreams[0].command[2]": func() []config.FieldError {
			_, p := newChild(load(""), 0, dir, environ, "three")
			return p
		},
		"upstreams[0].command[0]": func() []config.FieldError {
			cfg := load("")
			cfg.Upstreams[0].Command[0] = "./server"
			_, p := newChild(cfg, 0, dir, environ, key)
			return p
		},
	} {
		if got := try(); len(got) != 1 || got[0].Path != want || strings.Contains(got[0].Reason, key) {
			t.Errorf("%s: problems = %v", want, got)
		}
	}
}

func TestOpenAudit(t *testing.T) {
	dir := t.TempDir()
	o := audit.Options{Mode: pipeline.ModeEnforce, Logger: discard()}
	seen := map[string]bool{}
	for range 5 { // side by side, as several gateways would
		r, path, err := openAudit(&config.AuditFile{Dir: dir}, "files", o)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = closeAudit(r) }()
		if seen[path] || filepath.Dir(path) != dir {
			t.Errorf("path = %s", path)
		}
		seen[path] = true
	}
	path := filepath.Join(dir, "own.log")
	r, got, err := openAudit(&config.AuditFile{Path: path}, "files", o)
	if err != nil || got != path {
		t.Fatalf("path = %s, %v", got, err)
	}
	if err := closeAudit(r); err != nil {
		t.Error(err)
	}
	if err := closeAudit(r); err == nil {
		t.Error("the error of closing twice is lost")
	}
}

// blockedWriter waits for release in every Write.
type blockedWriter struct {
	buffer
	entered chan struct{}
	release chan struct{}
}

func (b *blockedWriter) Write(p []byte) (int, error) {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	<-b.release
	return b.buffer.Write(p)
}

func TestLogWriter(t *testing.T) {
	w := &blockedWriter{entered: make(chan struct{}, 1), release: make(chan struct{})}
	l := newLogWriter(w)
	line := []byte("first\n")
	_, _ = l.Write(line)
	copy(line, "reuse") // the caller may do that
	<-w.entered
	for range logQueue + 7 {
		if n, err := l.Write([]byte("line\n")); n != 5 || err != nil { // never blocks
			t.Fatal(n, err)
		}
	}
	l.close(time.Millisecond) // the reader is stuck: gives up
	close(w.release)
	l.close(waitLimit)
	got := w.String()
	if !strings.HasPrefix(got, "first\n") || strings.Count(got, "line\n") != logQueue || !strings.Contains(got, `"lines":7}`) {
		t.Errorf("log = %.300s, %d lines", got, strings.Count(got, "\n"))
	}
}
