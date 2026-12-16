// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/abdullahkureshi/agentgate/internal/config"
)

const configUsage = "usage: agentgate config validate <file>"

// runConfig runs "agentgate config <subcommand>". It returns 0 when the file
// is valid, 2 for an invalid file or bad usage, and 1 when the file cannot be
// read or the result cannot be written.
func runConfig(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("agentgate config validate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { _, _ = fmt.Fprintln(stderr, configUsage) }

	if len(args) == 0 || args[0] != "validate" {
		flags.Usage()
		return 2
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 1 {
		flags.Usage()
		return 2
	}

	path := flags.Arg(0)
	if _, err := config.Load(path); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		var verr *config.ValidationError
		if errors.As(err, &verr) {
			return 2
		}
		return 1
	}
	if _, err := fmt.Fprintf(stdout, "OK: %s is valid\n", path); err != nil {
		return 1
	}
	return 0
}
