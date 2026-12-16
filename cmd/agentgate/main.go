// SPDX-License-Identifier: Apache-2.0

// Command agentgate is the AgentGate security gateway binary.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

// version is set at build time:
//
//	go build -ldflags "-X main.version=v0.1.0" ./cmd/agentgate
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command line and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("agentgate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	showVersion := flags.Bool("version", false, "print the version and exit")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if flags.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "agentgate: unexpected arguments: %q\n", flags.Args())
		flags.Usage()
		return 2
	}

	if !*showVersion {
		flags.Usage()
		return 2
	}

	if _, err := fmt.Fprintf(stdout, "agentgate %s\n", version); err != nil {
		return 1
	}
	return 0
}
