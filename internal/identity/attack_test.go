// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

func hashOf(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// TestAlmostRightKeys: every single changed, missing or repeated byte of a
// valid key, and every form of its hash, gives the one refusal.
func TestAlmostRightKeys(t *testing.T) {
	key, hash := GenerateKey()
	bobKey, bobHash := GenerateKey()
	raw, err := hex.DecodeString(hash)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewStatic([]config.Agent{agent(t, "alice", hash), agent(t, "bob", bobHash)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	guesses := []pipeline.Credentials{
		{APIKey: " "}, {APIKey: "\t\r\n"}, {APIKey: "\x00"}, {APIKey: key + "\r\n"}, {APIKey: key + "\t"}, {APIKey: "\ufeff" + key},
		{APIKey: "Bearer " + key}, {APIKey: `"` + key + `"`}, {APIKey: key + "," + bobKey}, {APIKey: key + key},
		{APIKey: string(raw)}, {APIKey: strings.ToUpper(hash)}, {APIKey: "sha256:" + hash}, {APIKey: hashOf(hash)}, {APIKey: "[REDACTED]"},
		{BearerToken: key}, {BearerToken: "Bearer " + key}, {APIKey: hash, BearerToken: key},
	}
	for i := range len(key) {
		for bit := range 8 {
			b := []byte(key)
			b[i] ^= 1 << bit
			guesses = append(guesses, pipeline.Credentials{APIKey: string(b)})
		}
		guesses = append(guesses, pipeline.Credentials{APIKey: key[:i]}, pipeline.Credentials{APIKey: key[i+1:]},
			pipeline.Credentials{APIKey: key[:i] + key[i+1:]}, pipeline.Credentials{APIKey: key[:i] + key[i:i+1] + key[i:]},
			pipeline.Credentials{APIKey: key[:i] + bobKey[i:]})
	}
	want := pipeline.Deny("identity.unauthenticated", "authentication failed: missing or unknown agent key")
	refused := 0
	for i, c := range guesses {
		if c.APIKey == key || c.APIKey == bobKey { // key[:0] + bobKey[0:], or a mix with the same end
			continue
		}
		cc := &pipeline.CallContext{Credentials: c}
		d, err := s.Handle(context.Background(), cc)
		if err != nil || !reflect.DeepEqual(d, want) || !reflect.DeepEqual(cc.Identity, pipeline.Identity{}) {
			t.Errorf("guess %d: %v, %v, identity %+v", i, d, err, cc.Identity)
		}
		refused++
	}
	if refused < 600 {
		t.Errorf("only %d guesses", refused)
	}
}

// TestKeyLengthLimit: 512 bytes are the longest key that works.
func TestKeyLengthLimit(t *testing.T) {
	for n, want := range map[int]bool{1: true, 511: true, 512: true, 513: false, 1 << 20: false} {
		key := strings.Repeat("k", n)
		out, _, forwards := call(t, pipeline.Options{}, []config.Agent{agent(t, "a", hashOf(key))}, pipeline.Credentials{APIKey: key})
		if out.Allowed() != want || (forwards == 1) != want {
			t.Errorf("%d bytes: %v, want allowed %t", n, out, want)
		}
	}
}

// TestNothingSecretIsPrinted prints everything that a caller can hold after an
// accepted and after a refused call.
func TestNothingSecretIsPrinted(t *testing.T) {
	key, hash := GenerateKey()
	agents := []config.Agent{agent(t, "alice", hash)}
	raw, err := hex.DecodeString(hash)
	if err != nil {
		t.Fatal(err)
	}
	secrets := []string{key, key[4:24], hash, string(raw), hex.EncodeToString([]byte(key)), strings.Trim(fmt.Sprintf("%d", raw), "[]")}
	for _, presented := range []string{key, key + "x", hash} {
		var all bytes.Buffer
		log := slog.New(slog.NewJSONHandler(&all, &slog.HandlerOptions{Level: slog.LevelDebug}))
		s, err := NewStatic(agents, log)
		if err != nil {
			t.Fatal(err)
		}
		creds := pipeline.Credentials{APIKey: presented, BearerToken: presented}
		cc := &pipeline.CallContext{Method: "tools/call", Server: "fs", Tool: "x", Params: json.RawMessage(`{"name":"x"}`), Credentials: creds}
		show := func(vs ...any) {
			for _, v := range vs {
				for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
					_, _ = fmt.Fprintf(&all, verb+"\n", v)
				}
				log.Debug("x", "v", v)
				if b, err := json.Marshal(v); err == nil {
					all.Write(b)
				}
			}
		}
		show(cc, *cc, creds, s, *s, agents)
		out, rec, _ := call(t, pipeline.Options{Logger: log}, agents, creds)
		show(out, *out, rec.out, rec.identity)
		d, err := s.Handle(context.Background(), cc)
		show(d, err, cc, *cc, cc.Identity)
		for i, secret := range secrets {
			if strings.Contains(all.String(), secret) {
				t.Errorf("secret %d is printed", i)
			}
		}
	}
}

// TestConcurrentCalls shares one pipeline between agents, old and new keys and
// guesses. Run it with -race.
func TestConcurrentCalls(t *testing.T) {
	type client struct{ key, agent string }
	var clients []client
	var agents []config.Agent
	for i := range 6 {
		name := fmt.Sprintf("agent-%d", i)
		oldKey, oldHash := GenerateKey()
		newKey, newHash := GenerateKey()
		a := agent(t, name, oldHash, newHash)
		a.Groups = []string{name}
		agents = append(agents, a)
		clients = append(clients, client{oldKey, name}, client{newKey, name}, client{oldKey + "x", ""}, client{newHash, ""}, client{"", ""})
	}
	s, err := NewStatic(agents, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Stage 3 changes the groups it got, which must not reach another call.
	p, err := pipeline.New(pipeline.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
		[]pipeline.Interceptor{s, vandal{}}, []pipeline.Recorder{nullRecorder{}})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for worker := range 12 {
		wg.Go(func() {
			for i := range 300 {
				c := clients[(worker*7+i)%len(clients)]
				seen := ""
				cc := &pipeline.CallContext{Method: "tools/call", Server: "fs", Tool: "x", Params: json.RawMessage(`{"name":"x"}`), Credentials: pipeline.Credentials{APIKey: c.key}}
				out := p.Run(context.Background(), cc, pipeline.ForwarderFunc(func(_ context.Context, cc *pipeline.CallContext) (json.RawMessage, error) {
					seen = cc.Identity.Agent
					return json.RawMessage(`{}`), nil
				}))
				if out.Allowed() != (c.agent != "") || seen != c.agent {
					t.Errorf("key of %q: %v, forwarded for %q", c.agent, out, seen)
				}
			}
		})
	}
	wg.Wait()
}

// vandal denies a call whose groups another call changed, and changes them.
type vandal struct{}

func (vandal) Name() string          { return "vandal" }
func (vandal) Stage() pipeline.Stage { return pipeline.StagePolicy }
func (vandal) Handle(_ context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
	if len(cc.Identity.Groups) != 1 || cc.Identity.Groups[0] != cc.Identity.Agent {
		return pipeline.Deny("test.groups", "changed groups"), nil
	}
	cc.Identity.Groups[0] = "admins"
	return pipeline.Allow(), nil
}

type nullRecorder struct{}

func (nullRecorder) Name() string                { return "audit" }
func (nullRecorder) Ready(context.Context) error { return nil }
func (nullRecorder) Record(context.Context, *pipeline.CallContext, pipeline.Outcome) error {
	return nil
}

// TestFindComparesEveryHash reads the source: the loop over the hashes has no
// branch, so it cannot stop at a match. A timing test would not be reliable.
func TestFindComparesEveryHash(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "static.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	loops := 0
	ast.Inspect(file, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "find" {
			return true
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			loop, ok := n.(*ast.RangeStmt)
			if !ok {
				return true
			}
			loops++
			ast.Inspect(loop.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.BranchStmt, *ast.ReturnStmt, *ast.IfStmt, *ast.SwitchStmt:
					t.Errorf("the loop has a branch: %T", n)
				case *ast.BinaryExpr:
					if n.Op == token.LAND || n.Op == token.LOR || n.Op == token.EQL || n.Op == token.NEQ {
						t.Errorf("the loop has a comparison that is not constant-time: %s", n.Op)
					}
				}
				return true
			})
			return true
		})
		return false
	})
	if loops != 1 {
		t.Errorf("find has %d loops, want 1", loops)
	}
}
