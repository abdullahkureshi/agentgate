// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/gateway"
)

const stdioUsage = "usage: agentgate stdio --config <gateway.yaml> [--server <name>] [--key-file <path>]"

// messageLimit is how long the last message may take when nobody reads stderr.
const messageLimit = 200 * time.Millisecond

// runStdio runs "agentgate stdio": a gateway for the client that started it. It
// returns 0 when the client or a signal ended it, 2 for bad usage or a
// configuration that has to be changed, and 1 for everything else, also when the
// MCP server ended.
func runStdio(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("agentgate stdio", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		_, _ = fmt.Fprintln(stderr, stdioUsage)
		flags.PrintDefaults()
		_, _ = fmt.Fprintln(stderr, "\nThe key of the agent is in "+config.AgentKeyVariable+" or in the file of --key-file.")
	}
	o := gateway.StdioOptions{Version: version, Stdin: stdin, Stdout: stdout, Stderr: stderr, Environ: os.Environ()}
	flags.StringVar(&o.Config, "config", "", "the configuration `file`")
	flags.StringVar(&o.Server, "server", "", "`name` of the upstream to run; needed when several have transport stdio")
	flags.StringVar(&o.KeyFile, "key-file", "", "`file` with the key of the agent")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 || o.Config == "" {
		flags.Usage()
		return 2
	}

	// Clients send several signals when they stop a server, so the later ones must
	// not end the process either: signal.Stop is never called.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		<-stop
		cancel()
	}()
	// Without this, writing to a client that is gone would end the process before
	// the calls are recorded. signal.Ignore would be passed on to the MCP server.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)

	err := gateway.RunStdio(ctx, o)
	if err == nil {
		return 0
	}
	written := make(chan struct{})
	go func() {
		_, _ = fmt.Fprintf(stderr, "agentgate: %v\n", err)
		close(written)
	}()
	select {
	case <-written:
	case <-time.After(messageLimit):
	}
	var invalid *config.ValidationError
	var setup *gateway.SetupError
	if errors.As(err, &invalid) || errors.As(err, &setup) {
		return 2
	}
	return 1
}
