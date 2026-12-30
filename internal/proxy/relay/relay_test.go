// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

func TestLegacyConnection(t *testing.T) {
	for name, server := range map[string]func(context.Context, Request) (*jsonrpc.Response, error){"legacy": legacyServer, "dual": dualServer} {
		b := newBench(t, server, nil)
		contains(t, b.exchange(initialize), `"id":0,"result":`, `"protocolVersion":"2025-11-25"`)
		if got := b.exchange(initialized); got != "" {
			t.Errorf("%s: answer to a notification: %s", name, got)
		}
		contains(t, b.exchange(legacyTool(`"a"`)), `"id":"a","result":{"content"`)
		contains(t, b.exchange(`{"jsonrpc":"2.0","id":2,"method":"ping"}`), `"id":2,"result":{}`)
		contains(t, b.exchange(initialize), `"code":-32600`)
		contains(t, b.exchange(modernTool("3")), `"code":-32600`)
		if n := b.link.count("server/discover"); n != 0 {
			t.Errorf("%s: a legacy client caused %d probes", name, n)
		}
		// The client's IDs never reach the server, and its client name neither.
		if b.link.count(`"id":"a"`) != 0 || b.link.count(`"name":"c"`) != 0 {
			t.Errorf("%s: client data was forwarded: %q", name, b.link.sent)
		}
		want := []string{"initialize 0 allow", "notifications/initialized allow", "tools/call a allow", "ping 2 allow"}
		if got := b.audit.all(); !slices.Equal(got, want) {
			t.Errorf("%s: audit = %q, want %q", name, got, want)
		}
	}
}

func TestModernConnection(t *testing.T) {
	b := newBench(t, dualServer, nil)
	contains(t, b.exchange(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+modernMeta+`}}`), `"supportedVersions":["2026-07-28"]`)
	if b.session.era != mcp.EraAmbiguous {
		t.Error("server/discover fixed the era")
	}
	contains(t, b.exchange(modernTool("2")), `"id":2,"result":`)
	if b.session.era != mcp.EraModern {
		t.Error("the first call did not fix the era")
	}
	contains(t, b.exchange(initialize), `"code":-32600`)
	contains(t, b.exchange(legacyTool("3")), `"code":-32600`)
	if n := b.link.count("server/discover"); n != 2 { // the probe and the client's own
		t.Errorf("%d discover requests", n)
	}
	if n := b.link.count("initialize"); n != 0 {
		t.Error("initialize was forwarded")
	}
}

// TestModernClientFallsBack: behind a legacy server, a client that tries modern
// first must still be able to initialize.
func TestModernClientFallsBack(t *testing.T) {
	for _, first := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{` + modernMeta + `}}`,
		modernTool("1"),
	} {
		b := newBench(t, legacyServer, nil)
		contains(t, b.exchange(first), `"error":{"code":-32600`)
		contains(t, b.exchange(initialize), `"result":`)
		contains(t, b.exchange(legacyTool("2")), `"result":`)
		if b.link.count("tools/call") != 1 {
			t.Error("the modern call reached the legacy server")
		}
	}
}

func TestFallBackWhenProbeIsSilent(t *testing.T) {
	probe := make(chan struct{})
	b := newBench(t, func(ctx context.Context, r Request) (*jsonrpc.Response, error) {
		if r.Message.Method == "server/discover" {
			<-probe
			return result(discovered), nil
		}
		return dualServer(ctx, r)
	}, func(_ *Options, o *ServerOptions) { o.ProbeWait = 10 * time.Millisecond })
	contains(t, b.exchange(modernTool("1")), `"rule":"upstream.era_unknown"`)
	contains(t, b.exchange(modernTool("2")), `"rule":"upstream.era_unknown"`)
	if n := b.link.count("server/discover"); n != 1 {
		t.Errorf("%d probes, want one that stays open", n)
	}
	contains(t, b.exchange(initialize), `"result":`)

	// The late answer still counts, for the next connection.
	b.era.mu.Lock()
	running := b.era.probing
	b.era.mu.Unlock()
	close(probe)
	receive(t, "end of the probe", running)
	b.session = b.relay.Session(NewConnectionID())
	contains(t, b.exchange(modernTool("3")), `"result":`)
}

func TestInitializeRefused(t *testing.T) {
	b := newBench(t, modernServer, nil)
	contains(t, b.exchange(initialize), `"error":`)
	if b.session.era != mcp.EraAmbiguous || b.session.pending {
		t.Error("a refused initialize changed the connection")
	}
	contains(t, b.exchange(modernTool("1")), `"result":`)
}

// TestPending: messages that arrive while initialize runs are refused, because
// Begin has marked the connection before it returned.
func TestPending(t *testing.T) {
	reached, release := make(chan struct{}), make(chan struct{})
	b := newBench(t, func(ctx context.Context, r Request) (*jsonrpc.Response, error) {
		if r.Message.Method == "initialize" {
			close(reached)
			<-release
		}
		return dualServer(ctx, r)
	}, nil)
	opening := b.start(initialize)
	receive(t, "initialize at the server", reached)
	// The second initialize comes first, because its end must not end the wait.
	for _, raw := range []string{strings.Replace(initialize, `"id":0`, `"id":3`, 1), legacyTool("1"), modernTool("2")} {
		contains(t, b.exchange(raw), `"code":-32600`)
	}
	if n := b.link.count("tools/call"); n != 0 {
		t.Errorf("%d calls reached the server during initialize", n)
	}
	b.exchange(cancelOf("0")) // MCP forbids it
	close(release)
	contains(t, receive(t, "answer", opening), `"result":`)
	contains(t, b.exchange(legacyTool("4")), `"result":`)
	if len(b.link.cancelled) != 0 {
		t.Error("initialize was cancelled")
	}
}

// TestInitializeOvertakesModernCall: both arrive in one write.
func TestInitializeOvertakesModernCall(t *testing.T) {
	b := newBench(t, dualServer, nil)
	first, second := b.begin(modernTool("1")), b.begin(initialize)
	contains(t, text(t, first.Run(context.Background())), `"code":-32600`)
	contains(t, text(t, second.Run(context.Background())), `"result":`)
	first.End()
	second.End()
	contains(t, b.exchange(legacyTool("2")), `"result":`)

	b = newBench(t, dualServer, nil)
	first, second = b.begin(modernTool("1")), b.begin(initialize)
	contains(t, text(t, second.Run(context.Background())), `"result":`)
	contains(t, text(t, first.Run(context.Background())), `"code":-32600`)
	if b.link.count("tools/call") != 0 {
		t.Error("a modern call on a legacy connection was forwarded")
	}
}

func hang(started chan<- string) func(context.Context, Request) (*jsonrpc.Response, error) {
	return func(ctx context.Context, r Request) (*jsonrpc.Response, error) {
		if r.Message.Method != "tools/call" {
			return dualServer(ctx, r)
		}
		started <- r.Message.ID.String()
		<-ctx.Done()
		return nil, ctx.Err()
	}
}

func TestCancel(t *testing.T) {
	started := make(chan string, 4)
	b := newBench(t, hang(started), nil)
	b.exchange(initialize)
	running := b.start(legacyTool(`"a\/1"`))
	id := receive(t, "call at the server", started)
	for _, other := range []string{`"b"`, "1", `"A/1"`} {
		if got := b.exchange(cancelOf(other)); got != "" {
			t.Errorf("answer to a cancellation: %s", got)
		}
	}
	select {
	case got := <-running:
		t.Fatalf("a cancellation for another ID ended the call: %s", got)
	default:
	}
	b.exchange(cancelOf(`"a/1"`)) // the same string without the escape
	if got := receive(t, "end of the call", running); got != "" {
		t.Errorf("a cancelled call was answered: %s", got)
	}
	if want := `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":` + id + `}}`; !slices.Equal(b.link.cancelled, []string{want}) {
		t.Errorf("the server got %q, want %s", b.link.cancelled, want)
	}
	b.exchange(cancelOf(`"a/1"`)) // again, too late
	if got := b.audit.all(); !slices.Contains(got, "tools/call a/1 deny") || len(got) != 6+1 {
		t.Errorf("audit = %q", got)
	}
}

// TestCancelFirstModernCall: the connection has no era yet, and the call waits
// for the probe.
func TestCancelFirstModernCall(t *testing.T) {
	probing := make(chan struct{})
	b := newBench(t, func(_ context.Context, r Request) (*jsonrpc.Response, error) {
		if r.Message.Method != "server/discover" {
			t.Errorf("%s was forwarded", r.Message.Method)
		}
		close(probing)
		select {} // never answers
	}, nil)
	running := b.start(modernTool("1"))
	receive(t, "probe", probing)
	b.exchange(cancelOf("1"))
	if got := receive(t, "end of the call", running); got != "" {
		t.Errorf("a cancelled call was answered: %s", got)
	}
	if got := b.audit.all(); !slices.Contains(got, "notifications/cancelled allow") {
		t.Errorf("audit = %q", got)
	}
}

// TestCancelRace: an answer and a cancellation at the same time give one answer
// or none, and the ID and the slot are free afterwards.
func TestCancelRace(t *testing.T) {
	b := newBench(t, dualServer, func(o *Options, _ *ServerOptions) { o.MaxCalls = 1 })
	b.exchange(initialize)
	for range 300 {
		running := b.start(legacyTool("1"))
		b.exchange(cancelOf("1"))
		if got := receive(t, "end of the call", running); got != "" && !strings.Contains(got, `"id":1,"result":`) {
			t.Fatalf("answer = %s", got)
		}
	}
	if len(b.relay.slots) != 0 || len(b.session.running) != 0 {
		t.Errorf("%d slots and %d IDs in use", len(b.relay.slots), len(b.session.running))
	}
}

func TestSlotsAndDuplicateIDs(t *testing.T) {
	started := make(chan string, 4)
	b := newBench(t, hang(started), func(o *Options, _ *ServerOptions) { o.MaxCalls = 2 })
	b.exchange(initialize)
	one := b.start(legacyTool("1"))
	contains(t, b.exchange(legacyTool("1")), `"id":null,"error":{"code":-32600`)
	two := b.start(legacyTool(`"1"`)) // another ID
	receive(t, "call", started)
	receive(t, "call", started)
	busy := b.exchange(legacyTool("3"))
	contains(t, busy, `"id":3,"error":{"code":-31001`, `"rule":"gateway.too_many_calls"`)
	// A cancellation needs no slot.
	b.exchange(cancelOf("1"))
	receive(t, "end", one)
	three := b.start(legacyTool("1"))
	receive(t, "call with a free slot and ID", started)
	b.exchange(cancelOf(`"1"`))
	b.exchange(cancelOf("1"))
	receive(t, "end", two)
	receive(t, "end", three)
	if n := b.link.count("tools/call"); n != 3 {
		t.Errorf("%d calls at the server, want 3", n)
	}
	contains(t, b.log.String(), "too many calls are running", "duplicate request ID")
}

// TestSlotHeldUntilEnd: a client that does not take its answers gets no new
// slots.
func TestSlotHeldUntilEnd(t *testing.T) {
	b := newBench(t, dualServer, func(o *Options, _ *ServerOptions) { o.MaxCalls = 1 })
	b.exchange(initialize)
	c := b.begin(legacyTool("1"))
	c.Run(context.Background())
	contains(t, b.exchange(legacyTool("1")), "gateway.too_many_calls") // the ID is free, the slot is not
	c.End()
	c.End()
	contains(t, b.exchange(legacyTool("1")), `"result":`)
}

func TestTimeoutAndShutdown(t *testing.T) {
	started := make(chan string, 4)
	b := newBench(t, hang(started), func(o *Options, _ *ServerOptions) { o.Timeout = 30 * time.Millisecond })
	b.exchange(initialize)
	contains(t, b.exchange(legacyTool("1")), `"id":1,"error":{"code":-31001`, "timed out")

	b = newBench(t, hang(started), nil)
	b.exchange(initialize)
	ctx, cancel := context.WithCancel(context.Background())
	c, out := b.begin(legacyTool("1")), make(chan string, 1)
	<-started
	go func() { out <- text(t, c.Run(ctx)) }()
	receive(t, "call", started)
	cancel()
	contains(t, receive(t, "answer", out), `"id":1,"error":{"code":-31001`, "gateway.cancelled")
	if len(b.link.cancelled) != 1 {
		t.Error("the server was not told")
	}
}

// TestInitializeEnded: MCP forbids to cancel initialize, so the server is not told.
// The client can try again.
func TestInitializeEnded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := true
	b := newBench(t, func(ctx context.Context, r Request) (*jsonrpc.Response, error) {
		if first {
			first = false
			cancel()
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return dualServer(ctx, r)
	}, nil)
	c := b.begin(initialize)
	contains(t, text(t, c.Run(ctx)), `"id":0,"error":{"code":-31001`, "gateway.cancelled")
	c.End()
	if len(b.link.cancelled) != 0 {
		t.Errorf("the server got %q", b.link.cancelled)
	}
	contains(t, b.exchange(initialize), `"id":0,"result":`)
}

// TestInitializeNotCancelled: MCP forbids to cancel initialize. A client that does it
// anyway still gets the answer.
func TestInitializeNotCancelled(t *testing.T) {
	b := newBench(t, dualServer, nil)
	b.exchange(initialize)
	second := b.begin(initialize) // not allowed on this connection, and has an answer
	defer second.End()
	b.exchange(cancelOf("0"))
	contains(t, text(t, second.Run(context.Background())), `"id":0,"error":{"code":-32600`)
}

// stuckLink never takes a notification.
type stuckLink struct{ *link }

func (stuckLink) Notify(ctx context.Context, _ *jsonrpc.Notification) error {
	<-ctx.Done()
	return ctx.Err()
}

// TestNotificationLimit: the next message waits for a notification, so that has less
// time than a request. The clock is a fake one.
func TestNotificationLimit(t *testing.T) {
	for timeout, want := range map[time.Duration]time.Duration{time.Hour: 10 * time.Second, time.Second: time.Second} {
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, dualServer, func(o *Options, so *ServerOptions) {
				o.Timeout, so.Link = timeout, stuckLink{so.Link.(*link)}
			})
			b.exchange(initialize)
			begin := time.Now()
			b.exchange(initialized)
			if took := time.Since(begin); took != want {
				t.Errorf("with a timeout of %s, a notification waited %s, want %s", timeout, took, want)
			}
			if got := b.audit.all(); len(got) != 2 || !strings.Contains(got[1], "deny") {
				t.Errorf("audit = %q", got)
			}
		})
	}
}

// TestRefuse: messages that the transport cannot keep. Nothing runs and nothing is
// recorded.
func TestRefuse(t *testing.T) {
	started := make(chan string, 1)
	b := newBench(t, hang(started), nil)
	b.exchange(initialize)
	running := b.start(legacyTool("1"))
	receive(t, "call", started)
	refuse := func(raw string) string { return text(t, b.session.Refuse(parse(t, raw), WhyNoRoom)) }
	contains(t, refuse(legacyTool("2")), `"id":2,"error":{"code":-31001`, `"rule":"gateway.too_many_calls"`)
	if !b.session.Running(jsonrpc.IntID(1)) || b.session.Running(jsonrpc.IntID(2)) {
		t.Error("Running does not name the one call that runs")
	}
	contains(t, text(t, b.session.RefuseDuplicate(parse(t, legacyTool("1")).(*jsonrpc.Request))), `"id":null,"error":{"code":-32600`)
	for _, raw := range []string{initialized, cancelOf("1"), `{"jsonrpc":"2.0","id":1,"result":{}}`} {
		if got := refuse(raw); got != "" {
			t.Errorf("answer to %s: %s", raw, got)
		}
	}
	contains(t, b.log.String(), WhyNoRoom, "duplicate request ID")
	if n := strings.Count(b.log.String(), "cancellation=true"); n != 1 {
		t.Errorf("%d lost cancellations in the log, want 1", n)
	}
	if len(b.audit.all()) != 1 || b.link.count("tools/call") != 1 {
		t.Errorf("audit = %q", b.audit.all())
	}
	b.exchange(cancelOf("1"))
	receive(t, "end", running)
}

func TestUpstreamErrors(t *testing.T) {
	var answer func() (*jsonrpc.Response, error)
	b := newBench(t, func(ctx context.Context, r Request) (*jsonrpc.Response, error) {
		if r.Message.Method != "tools/call" {
			return dualServer(ctx, r)
		}
		return answer()
	}, nil)
	b.exchange(initialize)
	for want, f := range map[string]func() (*jsonrpc.Response, error){
		`"rule":"upstream.unavailable"`: func() (*jsonrpc.Response, error) { return nil, errors.New(injection) },
		`"rule":"upstream.invalid_result"`: func() (*jsonrpc.Response, error) {
			return nil, fmt.Errorf("%w: %s", pipeline.ErrInvalidResult, injection)
		},
		`"code":-5,"message":"upstream error -5"`: func() (*jsonrpc.Response, error) { return failure(-5), nil },
	} {
		answer = f
		got := b.exchange(legacyTool("1"))
		contains(t, got, want)
		if strings.Contains(got, injection) {
			t.Errorf("server text reached the client: %s", got)
		}
	}
}

func TestProgress(t *testing.T) {
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","_meta":{"progressToken":"a\/b"}}}`
	b := newBench(t, func(ctx context.Context, r Request) (*jsonrpc.Response, error) {
		if r.Message.Method != "tools/call" {
			return dualServer(ctx, r)
		}
		token, p, ok := ReadProgress(parse(t, `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"a/b","progress":1,"message":"`+injection+`"}}`).(*jsonrpc.Notification))
		if !ok || token != r.ProgressToken {
			t.Errorf("token = %q, %t; want %q", token, ok, r.ProgressToken)
		}
		r.Progress(p)
		r.Progress(mcp.ProgressParams{}) // unusable: dropped
		return result(callResult), nil
	}, nil)
	b.exchange(initialize)
	var got []string
	c, _ := b.session.Begin(parse(t, call), pipeline.Credentials{APIKey: "alice"}, func(n *jsonrpc.Notification) {
		raw, err := jsonrpc.Encode(n)
		if err != nil {
			t.Error(err)
		}
		got = append(got, string(raw))
	})
	c.Run(context.Background())
	c.End()
	if want := []string{`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"a\/b","progress":1}}`}; !slices.Equal(got, want) {
		t.Errorf("progress = %q\nwant       %q", got, want)
	}
	for _, raw := range []string{
		`{"jsonrpc":"2.0","method":"notifications/message","params":{"progressToken":1,"progress":1}}`,
		`{"jsonrpc":"2.0","method":"notifications/progress"}`,
		`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1.5,"progress":1}}`,
	} {
		if _, _, ok := ReadProgress(parse(t, raw).(*jsonrpc.Notification)); ok {
			t.Errorf("%s was taken as progress", raw)
		}
	}
}

func TestDroppedAndRefusedMessages(t *testing.T) {
	b := newBench(t, dualServer, nil)
	if c, refusal := b.session.Begin(parse(t, `{"jsonrpc":"2.0","id":1,"result":{}}`), pipeline.Credentials{}, nil); c != nil || refusal != nil {
		t.Error("a response of the client was not dropped")
	}
	if got := b.exchange(initialized); got != "" { // before initialize
		t.Errorf("answer to a notification: %s", got)
	}
	contains(t, b.exchange(legacyTool("1")), `"code":-32600`)
	contains(t, b.exchange(`{"jsonrpc":"2.0","id":2,"method":"resources/list","params":{`+modernMeta+`}}`), `"code":-32601`)
	if got := b.audit.all(); !slices.Equal(got, []string{"resources/list 2 deny"}) {
		t.Errorf("audit = %q", got)
	}
	if b.link.count("resources") != 0 {
		t.Error("a method that is not relayed reached the server")
	}
	if len(b.relay.slots) != 0 {
		t.Error("a refused request kept its slot")
	}
}

func TestAnswer(t *testing.T) {
	e := NewEra(nil)
	ping := &jsonrpc.Request{ID: jsonrpc.IntID(1), Method: "ping"}
	contains(t, text(t, e.Answer(ping)), `"result":{}`)
	contains(t, text(t, e.Answer(&jsonrpc.Request{ID: jsonrpc.IntID(1), Method: "sampling/createMessage"})), `-32601`)
	e.era = mcp.EraModern
	if e.Answer(ping) != nil {
		t.Error("a modern server got a response")
	}
	e.shookHands()
	if e.Answer(ping) == nil {
		t.Error("a dual-era server that uses the legacy era got no response")
	}
}

func TestEraKeepsAndAsksAgain(t *testing.T) {
	now := time.Unix(1000, 0)
	e := NewEra(func() time.Time { return now })
	var probes atomic.Int32
	answer := failure(-32601)
	ask := func() mcp.Era {
		e.ask(context.Background(), waitLimit, func() *jsonrpc.Response { probes.Add(1); return answer })
		era, _ := e.known()
		return era
	}
	check := func(era mcp.Era, n int32) {
		t.Helper()
		if got := ask(); got != era || probes.Load() != n {
			t.Fatalf("era %v after %d probes, want %v after %d", got, probes.Load(), era, n)
		}
	}
	check(mcp.EraLegacy, 1)
	now = now.Add(legacyFor - 1)
	check(mcp.EraLegacy, 1)
	now, answer = now.Add(1), nil // no answer: the old knowledge stays
	check(mcp.EraLegacy, 2)
	check(mcp.EraLegacy, 2) // too early for the next one
	for i, wait := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60} {
		now = now.Add(wait*time.Second - 1)
		check(mcp.EraLegacy, int32(2+i))
		now = now.Add(1)
		check(mcp.EraLegacy, int32(3+i))
	}
	now, answer = now.Add(time.Hour), result(discovered)
	check(mcp.EraModern, 11)
	now = now.Add(1000 * time.Hour)
	check(mcp.EraModern, 11)
}

func TestOneProbeForManyCalls(t *testing.T) {
	release := make(chan struct{})
	b := newBench(t, func(ctx context.Context, r Request) (*jsonrpc.Response, error) {
		if r.Message.Method == "server/discover" {
			<-release
		}
		return modernServer(ctx, r)
	}, func(o *Options, _ *ServerOptions) { o.MaxCalls = 20 })
	var answers []<-chan string
	for i := range 20 {
		answers = append(answers, b.start(modernTool(fmt.Sprint(i))))
	}
	close(release)
	for _, a := range answers {
		contains(t, receive(t, "answer", a), `"result":`)
	}
	if n := b.link.count("server/discover"); n != 1 {
		t.Errorf("%d probes", n)
	}
}

func TestOptions(t *testing.T) {
	for _, o := range []ServerOptions{{}, {Name: "x"}, {Link: &link{}}, {Name: "x", Link: &link{}, ProbeWait: -1}} {
		if _, err := NewServer(o); err == nil {
			t.Errorf("NewServer(%+v) accepted", o)
		}
	}
	s, err := NewServer(ServerOptions{Name: "x", Link: &link{}})
	if err != nil || s.opts.ProbeWait != defaultProbeWait || s.opts.Era == nil {
		t.Errorf("defaults: %+v, %v", s, err)
	}
	if _, err := New(Options{Server: s, Timeout: 1, MaxCalls: 1}); err == nil {
		t.Error("New without a pipeline accepted")
	}
	if a, b := NewConnectionID(), NewConnectionID(); len(a) != 32 || a == b {
		t.Errorf("connection IDs %q, %q", a, b)
	}
}
