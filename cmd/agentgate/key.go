// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"

	"github.com/abdullahkureshi/agentgate/internal/identity"
)

const keyUsage = "usage: agentgate key generate"

// runKey runs "agentgate key generate". It prints the key and its hash on
// stdout and what to do with them on stderr. It returns 2 for bad usage and 1
// when the result cannot be written.
func runKey(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || args[0] != "generate" {
		_, _ = fmt.Fprintln(stderr, keyUsage)
		if len(args) == 2 && args[0] == "generate" && (args[1] == "--help" || args[1] == "-h" || args[1] == "-help") {
			return 0
		}
		return 2
	}
	key, hash := identity.GenerateKey()
	if _, err := fmt.Fprintf(stdout, "key:        %s\nkey_sha256: %s\n", key, hash); err != nil {
		return 1
	}
	_, _ = fmt.Fprintln(stderr, "\nGive the key to the agent and put the hash in agents[].key_sha256 of gateway.yaml.\nThe key is not stored and cannot be shown again.")
	return 0
}
