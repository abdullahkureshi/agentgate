// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

// ADR-004 test 27.
var _ Forwarder = ForwarderFunc(nil)

func TestForwarderFunc(t *testing.T) {
	f := ForwarderFunc(func(context.Context, *CallContext) (json.RawMessage, error) { return json.RawMessage(`{}`), nil })
	if b, err := f.Forward(context.Background(), nil); err != nil || string(b) != "{}" {
		t.Fatalf("Forward = %s, %v", b, err)
	}
}

func TestUpstreamError(t *testing.T) {
	var none *UpstreamError
	if none.Error() != "upstream unavailable" || none.Unwrap() != nil {
		t.Error("nil UpstreamError")
	}
	e := &UpstreamError{Code: -32602, Message: fakeKey, Err: ErrInvalidResult}
	if e.Error() != "upstream error -32602" || !errors.Is(e, ErrInvalidResult) {
		t.Errorf("error = %v", e)
	}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	wantNoSecret(t, "json", string(b))
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		wantNoSecret(t, verb, fmt.Sprintf(verb, e))
	}
}

func TestUnavailable(t *testing.T) {
	if Unavailable(nil) != ErrUnavailable {
		t.Error("Unavailable(nil) is not ErrUnavailable")
	}
	cause := errors.New("cause")
	err := Unavailable(cause)
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, cause) || errors.Unwrap(err) != cause {
		t.Errorf("err = %v", err)
	}
	if err.Error() != "dependency unavailable: cause" {
		t.Errorf("text = %q", err)
	}
}
