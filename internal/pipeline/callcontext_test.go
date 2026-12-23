// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestPayload(t *testing.T) {
	cc := &CallContext{Params: json.RawMessage(`{"p":1}`), Result: json.RawMessage(`{"r":1}`)}
	for d, want := range map[Direction]string{0: `{"p":1}`, DirectionRequest: `{"p":1}`, DirectionResponse: `{"r":1}`} {
		cc.Direction = d
		if got := string(cc.Payload()); got != want {
			t.Errorf("direction %d: %s", d, got)
		}
	}
	for s := StageAuthenticate; s <= StageRecord; s++ {
		if want := s >= StageScanResult; (s.Direction() == DirectionResponse) != want {
			t.Errorf("stage %d has direction %d", s, s.Direction())
		}
	}
}

func TestAddRiskHostileScores(t *testing.T) {
	for _, c := range []struct{ in, want float64 }{
		{math.NaN(), 1}, {math.Inf(1), 1}, {math.Inf(-1), 0}, {-3, 0}, {7, 1}, {0.4, 0.4}, {0, 0},
	} {
		cc := &CallContext{}
		cc.AddRisk("x", c.in)
		if got, ok := cc.Risk["x"]; !ok || got != c.want {
			t.Errorf("AddRisk(%v) = %v, %t", c.in, got, ok)
		}
	}
	cc := &CallContext{}
	for _, s := range []float64{0.2, 0.9, 0.5, -1} {
		cc.AddRisk("x", s)
	}
	if cc.Risk["x"] != 0.9 {
		t.Errorf("risk = %v, want the highest", cc.Risk["x"])
	}
}

func TestSessionKey(t *testing.T) {
	id := Identity{User: "alice@example.com", Agent: "claude-code"}
	// Pinned: a change of the format breaks sessions across replicas.
	if got := SessionKey(id, "conn-1"); got != "s-0c0823070d503b9d4036f1611c5f6f17" {
		t.Errorf("key = %s", got)
	}
	seen := map[string]string{}
	for _, c := range []struct {
		id   Identity
		conn string
	}{
		{id, "conn-1"}, {id, "conn-2"}, {id, ""},
		{Identity{User: "bob@example.com", Agent: "claude-code"}, "conn-1"},
		{Identity{User: "alice@example.com", Agent: "cursor"}, "conn-1"},
		{Identity{User: "ab", Agent: "c"}, ""}, {Identity{User: "a", Agent: "bc"}, ""},
		{Identity{User: "", Agent: "abc"}, ""}, {Identity{User: "abc"}, ""}, {Identity{}, "abc"},
	} {
		k := SessionKey(c.id, c.conn)
		name := fmt.Sprintf("%q %q %q", c.id.User, c.id.Agent, c.conn)
		if other, ok := seen[k]; ok {
			t.Errorf("%s and %s share a key", name, other)
		}
		if len(k) != 34 || !strings.HasPrefix(k, "s-") {
			t.Errorf("key = %q", k)
		}
		seen[k] = name
	}
}

// TestClientValuesAreCutInLogs covers values that the client chooses.
func TestClientValuesAreCutInLogs(t *testing.T) {
	long := strings.Repeat("é", 100_000)
	cc := &CallContext{RequestID: long, Method: long + "\nlevel=ERROR", Tool: "x\n" + long}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("m", "call", cc)
	for _, s := range []string{buf.String(), fmt.Sprintf("%+v", cc)} {
		if len(s) > 4096 || !utf8.ValidString(s) || strings.Count(strings.TrimSpace(s), "\n") != 0 {
			t.Errorf("%d bytes: %.300s", len(s), s)
		}
	}
	if cut("aé", 2) != "a" || cut("aé", 3) != "aé" || cut("\x80\x80", 1) != "" {
		t.Error("cut")
	}
}

func TestNilCallContextPrints(t *testing.T) {
	var cc *CallContext
	if s := fmt.Sprintf("%v", cc); s != "<nil>" {
		t.Errorf("format = %q", s)
	}
	if cc.LogValue().String() != "<nil>" {
		t.Error("LogValue")
	}
}
