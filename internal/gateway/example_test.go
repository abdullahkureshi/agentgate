// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/tests/fixtures"
)

// TestExampleStarts: examples/stdio.yaml starts as it is, apart from the paths and
// the hash that it tells the user to change.
func TestExampleStarts(t *testing.T) {
	s := newSetup(t, "", "")
	text := readFile(t, "../../examples/stdio.yaml")
	hash := readFile(t, s.options.Config)
	_, hash, _ = strings.Cut(hash, `key_sha256: ["`)
	hash, _, _ = strings.Cut(hash, `"`)
	for old, value := range map[string]string{
		`"mcp-server-filesystem", "/home/you/work"`: "'" + fixtures.MCPServer(t) + "'",
		`/home/you/.local/state/agentgate`:          "'" + s.auditDir + "'",
		strings.Repeat("0", 64):                     hash,
	} {
		if strings.Count(text, old) != 1 {
			t.Fatalf("the example has %d times %s", strings.Count(text, old), old)
		}
		text = strings.Replace(text, old, value, 1)
	}
	s.options.Config = writeFile(t, "gateway.yaml", text)
	done := s.run(context.Background())
	if _, err := io.WriteString(s.stdin, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	if got, err := bufio.NewReader(s.stdout).ReadString('\n'); err != nil || !strings.Contains(got, `"id":1,"result":`) {
		t.Errorf("got %s, %v", got, err)
	}
	_ = s.stdin.Close()
	if err := wait(t, done); err != nil {
		t.Errorf("RunStdio = %v", err)
	}
	if !strings.Contains(s.stderr.String(), "prompt injection detection is on") {
		t.Errorf("the example does not look for prompt injection:\n%s", s.stderr)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- a file of the test
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestClientGuide: the entry for .mcp.json in the guide is valid, uses the server of
// the example and gives the key as a reference.
func TestClientGuide(t *testing.T) {
	_, block, ok := strings.Cut(readFile(t, "../../docs/clients/claude-code.md"), "```json\n")
	block, _, ended := strings.Cut(block, "```")
	if !ok || !ended {
		t.Fatal("the guide has no JSON block")
	}
	var file struct {
		MCPServers map[string]struct {
			Command string
			Args    []string
			Env     map[string]string
		}
	}
	if err := json.Unmarshal([]byte(block), &file); err != nil {
		t.Fatal(err)
	}
	server, ok := file.MCPServers["filesystem"]
	want := []string{"stdio", "--config", "/home/you/.config/agentgate/gateway.yaml", "--server", "filesystem"}
	if !ok || server.Command != "agentgate" || !slices.Equal(server.Args, want) || server.Env["AGENTGATE_KEY"] != "${AGENTGATE_KEY}" {
		t.Errorf("entry in the guide: %+v", file)
	}
	if !strings.Contains(readFile(t, "../../examples/stdio.yaml"), "name: filesystem") {
		t.Error("the example has no server filesystem")
	}
}
