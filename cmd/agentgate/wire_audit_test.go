// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

// TestWireAuditLog runs identity, access list and audit log together, as a
// gateway.yaml sets them up. Each call has one event with the agent and the
// rule that decided, the log is intact, and it holds no key and no payload.
func TestWireAuditLog(t *testing.T) {
	type verdict struct{ Decision, Rule string }
	const argument, result = "argument-text", "result-text"
	for _, m := range []struct {
		name string
		mode pipeline.Mode
	}{{"enforce", pipeline.ModeEnforce}, {"shadow", pipeline.ModeShadow}} {
		t.Run(m.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.log")
			g := newGateway(t, m.mode, wireAccess+"audit: { sinks: [file], file: { path: '"+path+"' } }\n")
			calls := []struct {
				agent, opener, key, method, tool, outcome string
				want                                      verdict // in enforce mode
			}{
				{"alice", "alice", g.keys["alice"], "tools/call", "read_file", "allow", verdict{"allow", ""}},
				{"alice", "alice", g.keys["alice"], "tools/call", "delete_repo", "deny", verdict{"deny", "access.no-delete"}},
				{"bob", "bob", g.keys["bob"], "tools/call", "write_file", "deny", verdict{"deny", "tools.unlisted"}},
				{"bob", "bob", g.keys["bob"], "tools/list", "", "allow", verdict{"redact", "tools.hidden"}},
				{"", "alice", g.keys["alice"] + "x", "tools/call", "read_file", "deny", verdict{"deny", "identity.unauthenticated"}},
			}
			e := eras[0]
			for _, c := range calls {
				g.answer = `{"content":[{"type":"text","text":"` + result + `"}]}`
				params := e.meta + `"name":"` + c.tool + `","arguments":{"n":"` + argument + `"}`
				if c.method == "tools/list" {
					g.answer = `{"tools":[` + readTool + "," + writeTool + "," + deleteTool + `]}`
					params = strings.TrimSuffix(e.meta, ",")
				}
				g.exchange(t, e.conn(c.opener), c.key, wireRequest(c.method, params))
			}

			if code, stdout, stderr := runCLI("audit", "verify", path); code != 0 || !strings.Contains(stdout, ": 6 event(s) in 1 chain(s)\n") {
				t.Fatalf("audit verify: code %d, %s%s", code, stdout, stderr)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for i, secret := range append(g.secrets, argument, result) {
				if strings.Contains(string(data), secret) {
					t.Errorf("text %d that must not be logged is in the audit log", i)
				}
			}
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			for i, c := range calls {
				var event struct {
					verdict
					Method, Mode, Outcome string
					Actor                 struct{ Agent string }
					Target                struct{ Server, Tool string }
					Evaluated             *verdict
					Detections            []any
				}
				line := lines[i+1] // after chain_start
				if err := json.Unmarshal([]byte(line), &event); err != nil {
					t.Fatal(err)
				}
				want, outcome, evaluated := c.want, c.outcome, event.Evaluated == nil
				if m.mode == pipeline.ModeShadow && c.agent != "" && c.want.Decision != "allow" {
					// Nothing is blocked or hidden, but the event names the rule. A
					// failed authentication is denied in shadow mode too.
					want, outcome = verdict{"allow", ""}, "allow"
					evaluated = event.Evaluated != nil && *event.Evaluated == c.want
				}
				if event.verdict != want || event.Outcome != outcome || !evaluated || event.Mode != m.name || event.Method != c.method ||
					event.Actor.Agent != c.agent || event.Target.Server != "fs" || event.Target.Tool != c.tool || len(event.Detections) != 0 {
					t.Errorf("call %d (%s %s): %s", i, c.method, c.tool, line)
				}
			}
		})
	}
}
