// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/abdullahkureshi/agentgate/internal/audit"
)

const auditUsage = "usage: agentgate audit verify [--expect-last <hash>] <file>"

// runAudit runs "agentgate audit <subcommand>". It returns 0 when the log is
// intact, 2 for a broken or empty log or bad usage, and 1 when the file cannot
// be read or the result cannot be written.
func runAudit(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("agentgate audit verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		_, _ = fmt.Fprintln(stderr, auditUsage)
		flags.PrintDefaults()
	}
	expect := flags.String("expect-last", "", "fail unless a chain in the file ends with this `hash`")

	if len(args) == 0 || args[0] != "verify" {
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
	// An empty value is an error too: it can come from an unset variable.
	expectSet := false
	flags.Visit(func(*flag.Flag) { expectSet = true })
	if expectSet && !audit.ValidHash(*expect) {
		_, _ = fmt.Fprintln(stderr, `agentgate: --expect-last must be "sha256:" and 64 lower case hex digits`)
		return 2
	}

	path := flags.Arg(0)
	f, err := os.Open(path) // #nosec G304 -- the operator chooses the file.
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "audit: %v\n", err)
		return 1
	}
	defer func() { _ = f.Close() }()
	rep, err := audit.Verify(f)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "audit: %v\n", err)
		return 1
	}

	switch {
	case rep.ProblemCount > 0:
		_, _ = fmt.Fprintf(stderr, "BROKEN: %s: %d problem(s), %d intact event(s)\n", path, rep.ProblemCount, rep.Events)
		for _, p := range rep.Problems {
			_, _ = fmt.Fprintf(stderr, "  line %d: %s\n", p.Line, p.Reason)
		}
		if more := rep.ProblemCount - uint64(len(rep.Problems)); more > 0 {
			_, _ = fmt.Fprintf(stderr, "  and %d more\n", more)
		}
		return 2
	case !rep.Valid():
		_, _ = fmt.Fprintf(stderr, "BROKEN: %s: the file has no events\n", path)
		return 2
	case expectSet && !slices.ContainsFunc(rep.Chains, func(c *audit.Chain) bool { return c.LastHash == *expect }):
		_, _ = fmt.Fprintf(stderr, "BROKEN: %s: no chain ends with the expected hash: events at the end are missing or were added, or the log was rewritten\n", path)
		return 2
	}
	return printChains(stdout, path, rep)
}

func printChains(stdout io.Writer, path string, rep *audit.Report) int {
	if _, err := fmt.Fprintf(stdout, "OK: %s: %d event(s) in %d chain(s)\n", path, rep.Events, len(rep.Chains)); err != nil {
		return 1
	}
	for _, c := range rep.Chains {
		if _, err := fmt.Fprintf(stdout, "  %s events=%d last=%s\n", c.ID, c.Events, c.LastHash); err != nil {
			return 1
		}
	}
	return 0
}
