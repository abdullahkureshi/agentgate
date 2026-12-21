// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestCredentials(t *testing.T) {
	for _, c := range []Credentials{{APIKey: "x"}, {BearerToken: "x"}, {PeerCerts: []*x509.Certificate{{}}}} {
		if c.Empty() {
			t.Error("Empty is true")
		}
		c.Clear()
		if !c.Empty() {
			t.Error("Clear left something")
		}
	}
	if s := (Credentials{APIKey: fakeKey}); s.String() != redacted || s.GoString() != redacted {
		t.Error("not redacted")
	}
}

// TestNoCredentialsOrPayloadInOutput is ADR-004 test 19.
func TestNoCredentialsOrPayloadInOutput(t *testing.T) {
	secret := `{"name":"read_file","arguments":{"key":"` + fakeKey + `"}}`
	fill := func(cc *CallContext) {
		cc.Params = json.RawMessage(secret)
		cc.Arguments = json.RawMessage(`{"key":"` + fakeKey + `"}`)
		cc.Result = json.RawMessage(secret)
		cc.Connection = fakeKey
		cc.BoundSession = fakeKey
	}
	check := func(where string, values ...any) {
		t.Helper()
		for _, v := range values {
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%q", "%x"} {
				wantNoSecret(t, where+" "+verb, fmt.Sprintf(verb, v))
			}
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			wantNoSecret(t, where+" json", string(b))
			var buf bytes.Buffer
			slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", slog.Any("v", v))
			slog.New(slog.NewTextHandler(&buf, nil)).Info("x", slog.Any("v", v), slog.Any("list", []any{v}))
			wantNoSecret(t, where+" slog", buf.String())
		}
	}

	cc := newCall()
	fill(cc)
	check("before", cc, cc.Credentials, &cc.Credentials)

	r := newRig()
	r.cc = cc
	r.cc.BoundSession = ""
	r.forward = func(_ context.Context, _ *CallContext) (json.RawMessage, error) {
		return json.RawMessage(`{"text":"` + fakeKey + `"}`), nil
	}
	out := r.run(t)
	wantVerdict(t, out.Decision, VerdictAllow)
	if !cc.Credentials.Empty() {
		t.Error("credentials left after Run")
	}
	check("after", cc, cc.Credentials, *out, out, out.Decision)
	check("content", Redact(json.RawMessage(secret), "r", "why"))
	check("upstream", Outcome{UpstreamErr: &UpstreamError{Code: 1, Message: fakeKey, Err: errors.New(fakeKey)}})
	wantNoSecret(t, "logs", r.logs.String())

	if s := fmt.Sprintf("%v", cc); !strings.Contains(s, "read_file") || !strings.Contains(s, "claude-code") {
		t.Errorf("format = %s", s)
	}
}
