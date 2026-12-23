// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

// audit keeps what the primary recorder got.
type audit struct {
	out      pipeline.Outcome
	identity pipeline.Identity
	calls    int
}

func (*audit) Name() string                { return "audit" }
func (*audit) Ready(context.Context) error { return nil }
func (a *audit) Record(_ context.Context, cc *pipeline.CallContext, out pipeline.Outcome) error {
	a.out, a.identity = out, cc.Identity
	a.calls++
	return nil
}

func parseHash(t testing.TB, hash string) config.KeyHash {
	t.Helper()
	h, err := config.ParseKeyHash(hash)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func agent(t testing.TB, name string, hashes ...string) config.Agent {
	t.Helper()
	a := config.Agent{Name: name}
	for _, h := range hashes {
		a.KeySHA256 = append(a.KeySHA256, parseHash(t, h))
	}
	return a
}

// call runs one tools/call through a real pipeline.
func call(t testing.TB, opts pipeline.Options, agents []config.Agent, creds pipeline.Credentials) (*pipeline.Outcome, *audit, int) {
	t.Helper()
	s, err := NewStatic(agents, opts.Logger)
	if err != nil {
		t.Fatal(err)
	}
	rec := &audit{}
	p, err := pipeline.New(opts, []pipeline.Interceptor{s}, []pipeline.Recorder{rec})
	if err != nil {
		t.Fatal(err)
	}
	forwards := 0
	cc := &pipeline.CallContext{Method: "tools/call", Server: "fs", Tool: "read_file", Params: json.RawMessage(`{"name":"read_file"}`), Credentials: creds}
	out := p.Run(context.Background(), cc, pipeline.ForwarderFunc(func(context.Context, *pipeline.CallContext) (json.RawMessage, error) {
		forwards++
		return json.RawMessage(`{"content":[]}`), nil
	}))
	if rec.calls != 1 {
		t.Errorf("recorded %d times, want 1", rec.calls)
	}
	return out, rec, forwards
}

func TestKnownKeys(t *testing.T) {
	alice, aliceHash := GenerateKey()
	next, nextHash := GenerateKey() // rotation: both keys work
	bob, bobHash := GenerateKey()
	a := agent(t, "alice", aliceHash, nextHash)
	a.Groups = []string{"developers"}
	agents := []config.Agent{a, agent(t, "bob", bobHash)}

	for _, c := range []struct {
		key  string
		want pipeline.Identity
	}{
		{alice, pipeline.Identity{Agent: "alice", Groups: []string{"developers"}, AuthBy: "api_key"}},
		{next, pipeline.Identity{Agent: "alice", Groups: []string{"developers"}, AuthBy: "api_key"}},
		{bob, pipeline.Identity{Agent: "bob", AuthBy: "api_key"}},
	} {
		out, rec, forwards := call(t, pipeline.Options{}, agents, pipeline.Credentials{APIKey: c.key})
		if !out.Allowed() || forwards != 1 || !reflect.DeepEqual(rec.identity, c.want) {
			t.Errorf("%s: outcome %v, forwards %d, identity %+v", c.want.Agent, out, forwards, rec.identity)
		}
	}

	// After the rotation the old hash is gone from the file.
	agents[0].KeySHA256 = agents[0].KeySHA256[1:]
	if out, _, forwards := call(t, pipeline.Options{}, agents, pipeline.Credentials{APIKey: alice}); out.Allowed() || forwards != 0 {
		t.Errorf("a removed key still works: %v", out)
	}
	if out, _, _ := call(t, pipeline.Options{}, agents, pipeline.Credentials{APIKey: next}); !out.Allowed() {
		t.Errorf("the new key does not work: %v", out)
	}
}

// TestRefusalsAreIdentical: every bad key gives the same outcome, in every mode,
// and nothing about keys is logged or recorded.
func TestRefusalsAreIdentical(t *testing.T) {
	key, hash := GenerateKey()
	other, _ := GenerateKey()
	long := strings.Repeat("a", maxKeyBytes+1)
	longSum := sha256.Sum256([]byte(long))
	// The second hash is one that no client can use.
	agents := []config.Agent{agent(t, "alice", hash), agent(t, "long", hex.EncodeToString(longSum[:]))}

	creds := map[string]pipeline.Credentials{
		"missing": {}, "over-long": {APIKey: long}, "huge": {APIKey: strings.Repeat(key, 10_000)}, "unknown": {APIKey: other},
		"first byte differs": {APIKey: "x" + key[1:]}, "last byte differs": {APIKey: key[:len(key)-1] + "!"},
		"cut": {APIKey: key[:len(key)-1]}, "longer": {APIKey: key + "a"}, "newline": {APIKey: key + "\n"}, "space": {APIKey: " " + key},
		"upper case": {APIKey: strings.ToUpper(key)}, "NUL": {APIKey: key + "\x00"}, "the hash": {APIKey: hash}, "no prefix": {APIKey: strings.TrimPrefix(key, config.AgentKeyPrefix)},
		"agent name": {APIKey: "alice"}, "invalid UTF-8": {APIKey: "\xff\xfe"},
		"right key as bearer token": {BearerToken: key}, "certificate": {PeerCerts: []*x509.Certificate{{}}},
	}
	want := pipeline.Deny("identity.unauthenticated", "authentication failed: missing or unknown agent key")
	for _, mode := range []pipeline.Mode{pipeline.ModeEnforce, pipeline.ModeShadow} {
		for name, c := range creds {
			var logs bytes.Buffer
			opts := pipeline.Options{Mode: mode, Logger: slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
			out, rec, forwards := call(t, opts, agents, c)
			if forwards != 0 || !reflect.DeepEqual(*out, pipeline.Outcome{Decision: want, Evaluated: want}) || !reflect.DeepEqual(rec.out, *out) {
				t.Errorf("mode %d, %s: forwards %d, outcome %+v", mode, name, forwards, out)
			}
			if !reflect.DeepEqual(rec.identity, pipeline.Identity{}) {
				t.Errorf("mode %d, %s: identity %+v", mode, name, rec.identity)
			}
			if logs.Len() != 0 {
				t.Errorf("mode %d, %s: logged %s", mode, name, logs.String())
			}
		}
	}
}

// TestEmptyKeyNeverMatches: NewStatic refuses the hash of an empty key, and find
// would not accept it either.
func TestEmptyKeyNeverMatches(t *testing.T) {
	sum := sha256.Sum256(nil)
	s := &Static{agents: []pipeline.Identity{{Agent: "empty"}}, hashes: []keyHash{{hash: parseHash(t, hex.EncodeToString(sum[:]))}}}
	for name, key := range map[string]string{"empty": "", "over-long": strings.Repeat("a", maxKeyBytes+1)} {
		cc := &pipeline.CallContext{Credentials: pipeline.Credentials{APIKey: key}}
		if d, err := s.Handle(context.Background(), cc); err != nil || d.Verdict != pipeline.VerdictDeny || cc.Identity.Agent != "" {
			t.Errorf("%s key: %v, %v, identity %+v", name, d, err, cc.Identity)
		}
	}
}

func TestNoAgents(t *testing.T) {
	key, _ := GenerateKey()
	var logs bytes.Buffer
	opts := pipeline.Options{Logger: slog.New(slog.NewTextHandler(&logs, nil))}
	out, _, forwards := call(t, opts, nil, pipeline.Credentials{APIKey: key})
	if out.Allowed() || forwards != 0 || out.Decision.RuleID != ruleUnauthenticated {
		t.Errorf("outcome %v", out)
	}
	if s := logs.String(); !strings.Contains(s, "level=WARN") || !strings.Contains(s, "no agents are configured") {
		t.Errorf("log = %q, want a warning", s)
	}
	if d, err := new(Static).Handle(context.Background(), &pipeline.CallContext{Credentials: pipeline.Credentials{APIKey: key}}); err != nil || d.Verdict != pipeline.VerdictDeny {
		t.Errorf("zero Static: %v, %v", d, err)
	}
}

func TestNewStaticRejects(t *testing.T) {
	_, h1 := GenerateKey()
	_, h2 := GenerateKey()
	emptySum := sha256.Sum256(nil)
	for name, agents := range map[string][]config.Agent{
		"no name":        {agent(t, "", h1)},
		"duplicate name": {agent(t, "a", h1), agent(t, "a", h2)},
		"no hash":        {agent(t, "a")},
		"unset hash":     {{Name: "a", KeySHA256: []config.KeyHash{{}}}},
		"empty key":      {agent(t, "a", h1, hex.EncodeToString(emptySum[:]))},
		"shared hash":    {agent(t, "a", h1), agent(t, "b", h2, h1)},
	} {
		s, err := NewStatic(agents, nil)
		if err == nil || s != nil {
			t.Errorf("%s: no error", name)
		} else if strings.Contains(err.Error(), h1) || strings.Contains(err.Error(), h2) {
			t.Errorf("%s: error shows a hash: %v", name, err)
		}
	}
}

// TestStaticKeepsItsState: neither the configuration nor a call can change it,
// and printing it shows no hash.
func TestStaticKeepsItsState(t *testing.T) {
	key, hash := GenerateKey()
	agents := []config.Agent{agent(t, "a", hash)}
	agents[0].Groups = []string{"g"}
	s, err := NewStatic(agents, nil)
	if err != nil {
		t.Fatal(err)
	}
	agents[0].Groups[0] = "admins"
	for range 2 {
		cc := &pipeline.CallContext{Credentials: pipeline.Credentials{APIKey: key}}
		if d, err := s.Handle(context.Background(), cc); err != nil || d.Verdict != pipeline.VerdictAllow || !slices.Equal(cc.Identity.Groups, []string{"g"}) {
			t.Fatalf("%v, %v, groups %v", d, err, cc.Identity.Groups)
		}
		cc.Identity.Groups[0] = "admins"
	}
	raw, _ := hex.DecodeString(hash)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q", "%d"} {
		if out := fmt.Sprintf(verb, s); strings.Contains(out, hash) || strings.Contains(out, string(raw)) || strings.Contains(out, strings.Trim(fmt.Sprintf("%d", raw), "[]")) {
			t.Errorf("%s shows the hash: %s", verb, out)
		}
	}
}

func TestGenerateKey(t *testing.T) {
	form := regexp.MustCompile(`^agk_[a-z2-7]{52}$`)
	seen := make(map[string]bool)
	for range 1000 {
		key, hash := GenerateKey()
		if !form.MatchString(key) {
			t.Fatalf("key has the wrong form (%d bytes)", len(key))
		}
		b, err := keyEncoding.DecodeString(strings.TrimPrefix(key, config.AgentKeyPrefix))
		if err != nil || len(b) != 32 {
			t.Fatalf("key holds %d random bytes, %v", len(b), err)
		}
		if sum := sha256.Sum256([]byte(key)); hash != hex.EncodeToString(sum[:]) {
			t.Fatal("the hash does not belong to the key")
		}
		if seen[key] || seen[hash] {
			t.Fatal("key or hash repeats")
		}
		seen[key], seen[hash] = true, true
	}
}

func BenchmarkHandle(b *testing.B) {
	var agents []config.Agent
	var key, hash string
	for i := range 100 {
		key, hash = GenerateKey()
		agents = append(agents, agent(b, fmt.Sprint("a", i), hash))
	}
	s, err := NewStatic(agents, nil)
	if err != nil {
		b.Fatal(err)
	}
	cc := &pipeline.CallContext{Credentials: pipeline.Credentials{APIKey: key}}
	for b.Loop() {
		_, _ = s.Handle(context.Background(), cc)
	}
}
