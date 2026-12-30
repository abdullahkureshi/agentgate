// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/audit"
	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
	"github.com/abdullahkureshi/agentgate/internal/proxy/relay"
	"github.com/abdullahkureshi/agentgate/internal/proxy/stdio"
)

// Limits for the last two steps of the shutdown.
const (
	closeAuditLimit = time.Second
	flushLogLimit   = 200 * time.Millisecond
)

// stallMargin is how much longer than one request a message may wait in the pipe
// until the MCP server counts as broken. A server that does one thing after the other
// reads nothing during a call, and can need this long to start.
const stallMargin = 30 * time.Second

// StdioOptions configures RunStdio.
type StdioOptions struct {
	Config  string // path of gateway.yaml
	Server  string // upstream name; empty when there is only one on stdio
	KeyFile string // empty: the key is in Environ
	Version string // of the gateway

	Stdin          io.Reader
	Stdout, Stderr io.Writer // MCP messages, and the log
	Environ        []string  // like os.Environ

	margin time.Duration // zero: stallMargin
}

// RunStdio is a gateway for one client on stdin and stdout and one MCP server that
// it runs as a child process. It returns nil when the client closed stdin or ctx
// ended. The server has ended then, with everything that it started; on Unix, a
// process that made its own session gets away (ADR-006). RunStdio never starts the
// server a second time.
//
// A *config.ValidationError or a *SetupError means that the user has to change
// something. No error holds a secret. Nothing is written to Stdout before the
// first answer.
func RunStdio(ctx context.Context, o StdioOptions) (err error) {
	logs := newLogWriter(o.Stderr)
	defer logs.close(flushLogLimit)
	log := slog.New(slog.NewJSONHandler(logs, nil))

	path, err := filepath.Abs(o.Config)
	if err != nil {
		return err
	}
	cfg, upstream, err := config.LoadStdio(path, o.Server)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(cfg.Upstreams, func(u config.Upstream) bool { return u.Name == upstream.Name })
	if problems := missing(cfg, i, log); len(problems) > 0 {
		return &config.ValidationError{File: path, Problems: problems}
	}
	key, err := readKey(o.Environ, o.KeyFile)
	if err != nil {
		return err
	}
	server, problems := newChild(cfg, i, filepath.Dir(path), o.Environ, key)
	if len(problems) > 0 {
		return &config.ValidationError{File: path, Problems: problems}
	}
	interceptors, err := stages(cfg, log)
	if err != nil {
		return err
	}

	mode := pipeline.ModeEnforce
	if cfg.Mode == config.ModeShadow {
		mode = pipeline.ModeShadow
		log.Warn("shadow mode: rules are evaluated, but they block nothing")
	}
	recorder, auditFile, err := openAudit(cfg.Audit.File, upstream.Name, audit.Options{Mode: mode, Version: o.Version, Logger: log})
	if err != nil {
		return err
	}
	// Last, when every call has recorded its event.
	defer func() { err = errors.Join(err, closeAudit(recorder)) }()
	p, err := pipeline.New(pipeline.Options{
		Mode:     mode,
		FailOpen: pipeline.FailOpen{Enabled: cfg.FailOpen.Enabled, Reason: cfg.FailOpen.Reason, Until: cfg.FailOpen.Until},
		Logger:   log,
	}, interceptors, []pipeline.Recorder{recorder})
	if err != nil {
		return err
	}
	if ctx.Err() != nil { // told to stop before anything runs
		return nil
	}

	era := relay.NewEra(nil)
	process, err := stdio.Start(server.command, stdio.ProcessOptions{
		Limits: jsonrpc.Limits{MaxMessageBytes: cfg.Limits.MaxResponseBytes}, Stall: cfg.RequestTimeout() + cmp.Or(o.margin, stallMargin),
		Answer: era.Answer, Secrets: server.secrets, Logger: log,
	})
	if err != nil {
		return err
	}
	defer process.Stop(ctx.Done())
	log.Info("gateway started", "version", o.Version, "server", upstream.Name, "mode", string(cfg.Mode), "program", server.command.Path,
		"directory", server.command.Dir, "variables", server.variables, "audit_file", auditFile)

	target, err := relay.NewServer(relay.ServerOptions{Name: upstream.Name, GatewayVersion: o.Version, Link: process, Era: era, Logger: log})
	if err != nil {
		return err
	}
	r, err := relay.New(relay.Options{
		Pipeline: p, Server: target, Timeout: cfg.RequestTimeout(), MaxCalls: cfg.Limits.MaxConcurrentCalls,
		GatewayVersion: o.Version, Logger: log,
	})
	if err != nil {
		return err
	}
	return stdio.Serve(ctx, stdio.ServeOptions{
		In: o.Stdin, Out: o.Stdout,
		Session:     r.Session(relay.NewConnectionID()),
		Credentials: pipeline.Credentials{APIKey: key},
		Limits:      jsonrpc.Limits{MaxMessageBytes: cfg.Limits.MaxRequestBytes},
		Ended:       process.Done(),
		Logger:      log,
	})
}

// closeAudit closes the audit log, unless the disk hangs.
func closeAudit(r *audit.Recorder) error {
	done := make(chan error, 1)
	go func() { done <- r.Close() }()
	timer := time.NewTimer(closeAuditLimit)
	defer timer.Stop()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("audit: close: %w", err)
		}
		return nil
	case <-timer.C:
		return errors.New("audit: closing the log takes too long")
	}
}
