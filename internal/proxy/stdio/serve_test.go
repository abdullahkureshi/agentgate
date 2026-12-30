// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
	"github.com/abdullahkureshi/agentgate/internal/proxy/relay"
)

const (
	initialize  = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`
	initialized = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
)

func toolCall(id int) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"echo"}}`, id)
}

// fakeLink is an MCP server made of functions.
type fakeLink struct {
	call   func(context.Context, relay.Request) (*jsonrpc.Response, error) // nil: an empty result
	notify func(context.Context) error
	slots  int // 0: testSlots
}

func (l *fakeLink) Call(ctx context.Context, r relay.Request) (*jsonrpc.Response, error) {
	switch {
	case r.Message.Method == "initialize":
		return &jsonrpc.Response{ID: r.Message.ID, Result: []byte(`{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"s","version":"1"}}`)}, nil
	case l.call != nil:
		return l.call(ctx, r)
	default:
		return &jsonrpc.Response{ID: r.Message.ID, Result: []byte(`{"content":[]}`)}, nil
	}
}

func (l *fakeLink) Notify(ctx context.Context, _ *jsonrpc.Notification) error {
	if l.notify != nil {
		return l.notify(ctx)
	}
	return nil
}

type allowAll struct{}

func (allowAll) Name() string          { return "auth" }
func (allowAll) Stage() pipeline.Stage { return pipeline.StageAuthenticate }
func (allowAll) Handle(_ context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
	cc.Identity = pipeline.Identity{Agent: "a"}
	return pipeline.Allow(), nil
}

// audit counts events. When stuck is set, it closes reached and waits for stuck with
// no regard to ctx. slow is how long the event of a notification takes.
type audit struct {
	slow           time.Duration
	mu             sync.Mutex
	events         []string
	reached, stuck chan struct{}
}

func (*audit) Name() string                { return "audit" }
func (*audit) Ready(context.Context) error { return nil }
func (a *audit) Record(_ context.Context, cc *pipeline.CallContext, out pipeline.Outcome) error {
	if a.stuck != nil && cc.Method == "tools/call" {
		close(a.reached)
		<-a.stuck
	}
	if strings.HasPrefix(cc.Method, "notifications/") {
		time.Sleep(a.slow)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, cc.Method+" "+out.Decision.RuleID)
	return nil
}

func (a *audit) count(event string) (n int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.events {
		if e == event {
			n++
		}
	}
	return n
}

// gateway is a running Serve with the client's ends of its pipes.
type gateway struct {
	t     *testing.T
	in    *io.PipeWriter
	out   *io.PipeReader
	lines *bufio.Reader
	log   *syncBuffer
	audit *audit
	ended chan struct{}
	stop  context.CancelFunc
	done  chan error
}

const testSlots = 4

func serve(t *testing.T, l *fakeLink, change func(*gateway, *ServeOptions)) *gateway {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	g := &gateway{t: t, in: inW, out: outR, lines: bufio.NewReader(outR), log: &syncBuffer{}, audit: &audit{}, ended: make(chan struct{}), stop: cancel, done: make(chan error, 1)}
	log := slog.New(slog.NewTextHandler(g.log, nil))
	p, err := pipeline.New(pipeline.Options{Logger: log, RecordTimeout: hour}, []pipeline.Interceptor{allowAll{}}, []pipeline.Recorder{g.audit})
	if err != nil {
		t.Fatal(err)
	}
	server, err := relay.NewServer(relay.ServerOptions{Name: "s", Link: l, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	r, err := relay.New(relay.Options{Pipeline: p, Server: server, Timeout: hour, MaxCalls: cmp.Or(l.slots, testSlots), Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	o := ServeOptions{
		In: inR, Out: outW, Session: r.Session(relay.NewConnectionID()), Ended: g.ended, Logger: log,
		Limits: jsonrpc.Limits{MaxMessageBytes: 500}, times: serveTimes{brake: hour, drain: hour, finish: hour, write: hour},
	}
	if change != nil {
		change(g, &o)
	}
	go func() { g.done <- Serve(ctx, o) }()
	t.Cleanup(func() {
		cancel()
		_ = inW.Close()
		_ = outR.Close()
	})
	return g
}

func (g *gateway) write(lines ...string) {
	g.t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := io.WriteString(g.in, strings.Join(lines, "\n")+"\n")
		done <- err
	}()
	if err := receive(g.t, "reader", done); err != nil {
		g.t.Error(err)
	}
}

// read returns the next message, which must be valid.
func (g *gateway) read() string {
	g.t.Helper()
	got := make(chan string, 1)
	go func() {
		s, err := g.lines.ReadString('\n')
		if err != nil {
			s = err.Error()
		}
		got <- strings.TrimSuffix(s, "\n")
	}()
	s := receive(g.t, "message", got)
	if _, err := jsonrpc.Parse([]byte(s), jsonrpc.Limits{}); err != nil {
		g.t.Errorf("the client read %q: %v", s, err)
	}
	return s
}

func (g *gateway) want(parts ...string) {
	g.t.Helper()
	got := g.read()
	for _, p := range parts {
		if !strings.Contains(got, p) {
			g.t.Errorf("got  %s\nwant %s", got, p)
		}
	}
}

func (g *gateway) open() {
	g.t.Helper()
	g.write(initialize)
	g.want(`"id":0,"result":`)
	g.write(initialized)
}

func (g *gateway) wantEnd(want error) {
	g.t.Helper()
	if err := receive(g.t, "end of Serve", g.done); !errors.Is(err, want) {
		g.t.Errorf("Serve = %v, want %v", err, want)
	}
}

// untilCancelled is a call that ends only with its context.
func untilCancelled(started chan<- struct{}) func(context.Context, relay.Request) (*jsonrpc.Response, error) {
	return func(ctx context.Context, _ relay.Request) (*jsonrpc.Response, error) {
		started <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
}

func TestServeMessages(t *testing.T) {
	g := serve(t, &fakeLink{}, nil)
	g.open()
	g.write("", " \t\r", `{"jsonrpc":"2.0","id":9,"result":{}}`) // nothing comes back
	g.write("not json")
	g.want(`"id":null`, `-32700`)
	g.write("[" + toolCall(1) + "]")
	g.want(`"id":null`, "batch requests are not supported")
	g.write(`{"jsonrpc":"2.0","id":1,"method":"` + strings.Repeat("x", 1000) + `"}`)
	g.want(`"id":null`, "exceeds size limit of 500 bytes")
	g.write(`{"jsonrpc":"2.0","id":1}`)
	g.want(`"id":1`, `-32600`)
	g.write(toolCall(1) + "\r")
	g.want(`"id":1,"result":`)
	if _, err := io.WriteString(g.in, toolCall(2)); err != nil { // without its line feed
		t.Fatal(err)
	}
	_ = g.in.Close()
	g.wantEnd(nil)
	if n := g.audit.count("tools/call "); n != 1 {
		t.Errorf("%d calls ran, want 1", n)
	}
	if !strings.Contains(g.log.String(), "the client closed the input") {
		t.Errorf("log = %s", g.log)
	}
}

// TestServeNotificationFirst: a call cannot overtake notifications/initialized.
func TestServeNotificationFirst(t *testing.T) {
	reached, release, called := make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)
	g := serve(t, &fakeLink{
		notify: func(context.Context) error {
			close(reached)
			<-release
			return nil
		},
		call: func(_ context.Context, r relay.Request) (*jsonrpc.Response, error) {
			called <- struct{}{}
			return &jsonrpc.Response{ID: r.Message.ID, Result: []byte(`{"content":[]}`)}, nil
		},
	}, nil)
	g.write(initialize)
	g.want(`"result":`)
	g.write(initialized + "\n" + toolCall(1))
	receive(t, "notification", reached)
	select {
	case <-called:
		t.Error("the call was faster than the notification before it")
	case <-time.After(50 * time.Millisecond): // only gives a mistake the time to show
	}
	close(release)
	g.want(`"id":1,"result":`)
}

// TestServeEnds: whatever ends the connection, a running call gets its answer and
// its audit event.
func TestServeEnds(t *testing.T) {
	const cancelled = "tools/call gateway.cancelled"
	for name, tt := range map[string]struct {
		times serveTimes
		end   func(*gateway)
		event string
		want  error
	}{
		"input closed": {serveTimes{drain: time.Millisecond, finish: hour, write: hour}, func(g *gateway) { _ = g.in.Close() }, cancelled, nil},
		"told to stop": {serveTimes{drain: hour, finish: hour, write: hour}, func(g *gateway) { g.stop() }, cancelled, nil},
		"server ended": {serveTimes{drain: hour, finish: hour, write: hour}, func(g *gateway) { close(g.ended) }, "tools/call upstream.unavailable", ErrServerEnded},
		"stop while it drains": {serveTimes{drain: hour, finish: hour, write: hour}, func(g *gateway) {
			_ = g.in.Close()
			for !strings.Contains(g.log.String(), "the connection ends") {
				time.Sleep(time.Millisecond)
			}
			g.stop()
		}, cancelled, nil},
	} {
		t.Run(name, func(t *testing.T) {
			started := make(chan struct{}, 1)
			var g *gateway
			g = serve(t, &fakeLink{call: func(ctx context.Context, _ relay.Request) (*jsonrpc.Response, error) {
				started <- struct{}{}
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-g.ended:
					return nil, errEnded
				}
			}}, func(_ *gateway, o *ServeOptions) { o.times = tt.times })
			g.open()
			g.write(toolCall(1))
			receive(t, "call", started)
			tt.end(g)
			g.want(`"id":1,"error":{"code":-31001`)
			g.wantEnd(tt.want)
			if g.audit.count(tt.event) != 1 {
				t.Errorf("events = %q, want %q", g.audit.events, tt.event)
			}
		})
	}
}

// TestServeStuckNotification: the server neither reads nor lives, and Serve is
// waiting for a notification to be written.
func TestServeStuckNotification(t *testing.T) {
	stuck := make(chan struct{})
	g := serve(t, &fakeLink{notify: func(ctx context.Context) error {
		close(stuck)
		<-ctx.Done()
		return ctx.Err()
	}}, func(_ *gateway, o *ServeOptions) { o.times.drain = time.Millisecond })
	g.open()
	receive(t, "notification", stuck)
	close(g.ended)
	g.wantEnd(ErrServerEnded)
	if g.audit.count("notifications/initialized gateway.cancelled") != 1 {
		t.Errorf("events = %q", g.audit.events)
	}
}

// TestServeEndDuringNotification: the server takes no messages, so notifications
// wait, more of them than the gateway keeps. The client closes its input, and Serve
// ends within its own times. The clock is a fake one.
func TestServeEndDuringNotification(t *testing.T) {
	for waiting, want := range map[int]time.Duration{
		0:                defaultServeTimes.drain,
		1:                defaultServeTimes.drain,
		clientAhead - 1:  defaultServeTimes.drain,
		clientAhead:      defaultServeTimes.brake + defaultServeTimes.drain, // it has just stopped reading
		10 * clientAhead: defaultServeTimes.drain,                           // the brake is over
	} {
		t.Run(fmt.Sprint(waiting), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := serve(t, &fakeLink{notify: func(ctx context.Context) error {
					<-ctx.Done()
					return ctx.Err()
				}}, func(_ *gateway, o *ServeOptions) { o.times = defaultServeTimes })
				g.open() // the first notification
				for range waiting {
					g.write(initialized)
				}
				synctest.Wait()
				begin := time.Now()
				_ = g.in.Close()
				g.wantEnd(nil)
				if took := time.Since(begin); took != want {
					t.Errorf("the end took %s, want %s", took, want)
				}
				if n := g.audit.count("notifications/initialized gateway.cancelled"); n != 1 {
					t.Errorf("%d notifications have an event, want the one that ran", n)
				}
				// The others have a line in the log each.
				if n := strings.Count(g.log.String(), "refused a message of the client"); n != waiting {
					t.Errorf("%d dropped notifications are in the log, want %d", n, waiting)
				}
			})
		})
	}
}

// TestServeBurst: many messages at once, faster than the notifications between them
// get through. The server is healthy and the client reads, so every request has one
// answer, every cancellation works, and nothing is refused. The clock is a fake one.
func TestServeBurst(t *testing.T) {
	for _, calls := range []int{100, 300, 1000} {
		for name, perAnswer := range map[string]time.Duration{"fast client": 0, "slow client": 3 * time.Millisecond} {
			t.Run(fmt.Sprint(calls, " ", name), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					// Every fifth call ends only when it is cancelled.
					g := serve(t, &fakeLink{slots: calls, call: func(ctx context.Context, r relay.Request) (*jsonrpc.Response, error) {
						if strings.Contains(string(r.Message.Params), `"hang"`) {
							<-ctx.Done()
							return nil, ctx.Err()
						}
						return &jsonrpc.Response{ID: r.Message.ID, Result: []byte(`{"content":[]}`)}, nil
					}}, func(g *gateway, o *ServeOptions) {
						g.audit.slow = 2 * time.Millisecond
						o.times.brake = defaultServeTimes.brake
					})
					g.open()
					var burst []string
					for id := 1; id <= calls; id++ {
						if id%5 != 0 {
							burst = append(burst, toolCall(id))
						} else {
							burst = append(burst, strings.Replace(toolCall(id), "echo", "hang", 1), fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":%d}}`, id), initialized)
						}
					}
					go func() { _, _ = io.WriteString(g.in, strings.Join(burst, "\n")+"\n") }()

					var mu sync.Mutex
					answers := map[string]int{}
					go func() {
						for {
							s, err := g.lines.ReadString('\n')
							if err != nil {
								return
							}
							mu.Lock()
							answers[s]++
							mu.Unlock()
							time.Sleep(perAnswer)
						}
					}()
					time.Sleep(time.Minute)
					synctest.Wait()

					mu.Lock()
					defer mu.Unlock()
					for id := 1; id <= calls; id++ {
						want := 1
						if id%5 == 0 {
							want = 0
						}
						if n := answers[fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"content":[]}}`+"\n", id)]; n != want {
							t.Errorf("call %d has %d results, want %d", id, n, want)
						}
					}
					if want := calls - calls/5; len(answers) != want {
						t.Errorf("%d different messages, want %d", len(answers), want)
					}
					for event, want := range map[string]int{
						"notifications/cancelled ":     calls / 5,
						"notifications/initialized ":   calls/5 + 1,
						"tools/call gateway.cancelled": calls / 5,
						"tools/call ":                  calls - calls/5,
					} {
						if n := g.audit.count(event); n != want {
							t.Errorf("%d events %q, want %d", n, event, want)
						}
					}
					if strings.Contains(g.log.String(), "refused") {
						t.Error("a message was refused")
					}
				})
			})
		}
	}
}

// TestServeRefusalsArrive: the server is stuck and the client reads slowly. The
// refusals of all requests that the gateway cannot keep still arrive.
func TestServeRefusalsArrive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := serve(t, &fakeLink{notify: func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		}}, func(_ *gateway, o *ServeOptions) { o.times.brake = defaultServeTimes.brake })
		g.open()
		const calls = 10 * clientAhead
		go func() {
			for id := range calls {
				_, _ = io.WriteString(g.in, toolCall(id+1)+"\n")
			}
		}()
		for id := clientAhead + 1; id <= calls; id++ {
			time.Sleep(time.Millisecond)
			g.want(fmt.Sprintf(`"id":%d,"error":`, id), "gateway.too_many_calls")
		}
	})
}

// TestServeNobodyReads: the server takes a notification no more and the client reads
// no refusals. The end of the server or a signal still ends Serve in a fixed time.
func TestServeNobodyReads(t *testing.T) {
	for name, tt := range map[string]struct {
		end  func(*gateway)
		want error
	}{
		"server ended": {func(g *gateway) { close(g.ended) }, ErrServerEnded},
		"told to stop": {func(g *gateway) { g.stop() }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := serve(t, &fakeLink{notify: func(ctx context.Context) error {
					<-ctx.Done()
					return ctx.Err()
				}}, func(_ *gateway, o *ServeOptions) { o.times = defaultServeTimes })
				g.open()
				go func() {
					for id := range 10 * clientAhead {
						_, _ = io.WriteString(g.in, toolCall(id+1)+"\n")
					}
				}()
				time.Sleep(5 * time.Second)
				synctest.Wait()
				begin := time.Now()
				tt.end(g)
				g.wantEnd(tt.want)
				if took, most := time.Since(begin), defaultServeTimes.drain+defaultServeTimes.write; took > most {
					t.Errorf("the end took %s, want at most %s", took, most)
				}
				_ = g.in.Close()
			})
		})
	}
}

// TestServeDuplicateID: a second request with the ID of one that waits or runs gets
// an answer with a null ID, whether there is room for it or not. The first one has
// the only answer with that ID.
func TestServeDuplicateID(t *testing.T) {
	for name, more := range map[string]int{"room": 0, "no room": clientAhead - 1} {
		t.Run(name, func(t *testing.T) {
			release, started, answer := make(chan struct{}), make(chan struct{}, 1), make(chan struct{})
			g := serve(t, &fakeLink{
				notify: func(context.Context) error {
					<-release
					return nil
				},
				call: func(_ context.Context, r relay.Request) (*jsonrpc.Response, error) {
					started <- struct{}{}
					<-answer
					return &jsonrpc.Response{ID: r.Message.ID, Result: []byte(`{"content":[]}`)}, nil
				},
			}, func(_ *gateway, o *ServeOptions) { o.times.brake = 0 })
			const invalid = `{"jsonrpc":"2.0","id":1}` // no request, but its answer names the ID too
			g.write(initialize)
			g.want(`"id":0,"result":`)
			g.write(toolCall(1)) // runs
			receive(t, "call", started)
			g.write(initialized, toolCall(2)) // waits
			for range more {
				g.write(`{"jsonrpc":"2.0","id":9,"result":{}}`)
			}
			g.write(toolCall(1), toolCall(2), invalid, strings.Replace(invalid, "1}", "2}", 1))
			if more == 0 {
				close(release) // they are answered in their turn
			}
			for range 4 {
				g.want(`"id":null,"error":{"code":-32600`)
			}
			if more != 0 {
				close(release)
			}
			receive(t, "second call", started)
			close(answer)
			first, second := g.read(), g.read()
			if strings.Contains(first, `"id":2`) {
				first, second = second, first
			}
			if !strings.Contains(first, `"id":1,"result":`) || !strings.Contains(second, `"id":2,"result":`) {
				t.Errorf("answers = %s, %s", first, second)
			}
			g.write(toolCall(1)) // free again
			g.want(`"id":1,"result":`)
			if n := g.audit.count("tools/call "); n != 3 {
				t.Errorf("%d calls ran, want 3", n)
			}
		})
	}
}

// TestServeAhead: messages behind a notification that waits keep their order. Those
// that the gateway has no room for are refused, and the memory stays bounded.
func TestServeAhead(t *testing.T) {
	release, called := make(chan struct{}), make(chan struct{}, clientAhead)
	g := serve(t, &fakeLink{
		notify: func(context.Context) error {
			<-release
			return nil
		},
		call: func(_ context.Context, r relay.Request) (*jsonrpc.Response, error) {
			called <- struct{}{}
			return &jsonrpc.Response{ID: r.Message.ID, Result: []byte(`{"content":[]}`)}, nil
		},
	}, func(_ *gateway, o *ServeOptions) { o.times.brake = 0 })
	g.open()
	g.write(toolCall(1))
	for range clientAhead - 1 {
		g.write(`{"jsonrpc":"2.0","id":9,"result":{}}`) // has no effect
	}
	g.write(initialized, toolCall(2), "not json", "")
	g.want(`"id":2,"error":`, "gateway.too_many_calls")
	g.want(`"id":null,"error":{"code":-32700`)
	if len(called) != 0 {
		t.Error("a call was faster than the notification before it")
	}
	close(release)
	g.want(`"id":1,"result":`)
	_ = g.in.Close()
	g.wantEnd(nil)
	if n := g.audit.count("tools/call "); n != 1 {
		t.Errorf("%d calls ran, want 1", n)
	}
}

// TestServeAheadBeforeTheEnd: what the client sent before it closed its input still
// runs, when the server takes the notification in time.
func TestServeAheadBeforeTheEnd(t *testing.T) {
	release := make(chan struct{})
	g := serve(t, &fakeLink{notify: func(context.Context) error {
		<-release
		return nil
	}}, nil)
	g.open()
	g.write(toolCall(1))
	_ = g.in.Close()
	close(release)
	g.want(`"id":1,"result":`)
	g.wantEnd(nil)
}

// TestServeStopsTaking: after the end, a message that has arrived does not start.
func TestServeStopsTaking(t *testing.T) {
	in := make(chan received, 1)
	in <- received{line: []byte(toolCall(1))}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := &client{in: in} // without a session, so that a message would panic
	c.receive(ctx, context.Background())
	if len(in) != 1 {
		t.Error("a message was taken after the end")
	}
}

// TestServeClientDoesNotRead: a client that takes no answers uses up its queue and
// its slots, and cannot hold up the end.
func TestServeClientDoesNotRead(t *testing.T) {
	g := serve(t, &fakeLink{}, func(_ *gateway, o *ServeOptions) { o.times.write = time.Millisecond })
	g.open()
	const calls = 200
	written := make(chan struct{})
	go func() {
		defer close(written)
		for i := range calls {
			if _, err := io.WriteString(g.in, toolCall(i+1)+"\n"); err != nil {
				return
			}
		}
	}()
	// Results and refusals fill the queue, while one is being written.
	for g.audit.count("tools/call ")+strings.Count(g.log.String(), "too many calls") < clientQueue+1 {
		time.Sleep(time.Millisecond)
	}
	g.stop()
	g.wantEnd(nil)
	if n := g.audit.count("tools/call "); n > clientQueue+1+testSlots {
		t.Errorf("%d calls ran for a client that does not read", n)
	}
	if !strings.Contains(g.log.String(), "does not take the last answers") {
		t.Errorf("log = %s", g.log)
	}
	_ = g.in.Close()
	receive(t, "end of the client", written)
}

// TestServeClientGone: writing fails, although the input stays open.
func TestServeClientGone(t *testing.T) {
	started := make(chan struct{}, 1)
	g := serve(t, &fakeLink{call: untilCancelled(started)}, func(_ *gateway, o *ServeOptions) { o.times.drain = time.Millisecond })
	g.open()
	g.write(toolCall(1))
	receive(t, "call", started)
	_ = g.out.Close()
	g.write("not json") // its answer cannot be written
	g.wantEnd(nil)
	if g.audit.count("tools/call gateway.cancelled") != 1 {
		t.Errorf("events = %q", g.audit.events)
	}
	if !strings.Contains(g.log.String(), "the client does not take messages") {
		t.Errorf("log = %s", g.log)
	}
}

// TestServeStuckCall: a call that ignores its cancellation cannot hold up the end,
// and the log says that an event can be missing.
func TestServeStuckCall(t *testing.T) {
	g := serve(t, &fakeLink{}, func(g *gateway, o *ServeOptions) {
		g.audit.reached, g.audit.stuck = make(chan struct{}), make(chan struct{})
		o.times = serveTimes{drain: hour, finish: time.Millisecond, write: time.Millisecond}
	})
	defer close(g.audit.stuck)
	g.open()
	g.write(toolCall(1))
	receive(t, "event", g.audit.reached)
	g.stop()
	g.wantEnd(nil)
	if !strings.Contains(g.log.String(), "calls do not end") {
		t.Errorf("log = %s", g.log)
	}
}

// TestServeFlood: more calls than slots. The rest is refused at once.
func TestServeFlood(t *testing.T) {
	const calls = 1000
	started := make(chan struct{}, calls)
	g := serve(t, &fakeLink{call: untilCancelled(started)}, nil)
	g.open()
	go func() {
		for i := range calls {
			_, _ = io.WriteString(g.in, toolCall(i+1)+"\n")
		}
	}()
	for range calls - testSlots {
		g.want("gateway.too_many_calls")
	}
	for range testSlots {
		receive(t, "call", started)
	}
	if len(started) != 0 {
		t.Error("more calls than slots reached the server")
	}
	// A cancellation gets through, frees the slot, and has no answer.
	g.write(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	for g.audit.count("tools/call gateway.cancelled") != 1 {
		time.Sleep(time.Millisecond)
	}
	g.stop()
	for i := 2; i <= testSlots; i++ {
		if got := g.read(); strings.Contains(got, `"id":1,`) {
			t.Errorf("answer to a cancelled request: %s", got)
		}
	}
	g.wantEnd(nil)
}

// TestServeProgressOrder: progress never comes after the answer.
func TestServeProgressOrder(t *testing.T) {
	g := serve(t, &fakeLink{call: func(_ context.Context, r relay.Request) (*jsonrpc.Response, error) {
		for i := range 3 {
			r.Progress(progressParams{Progress: fmt.Appendf(nil, "%d", i)})
		}
		return &jsonrpc.Response{ID: r.Message.ID, Result: []byte(`{"content":[]}`)}, nil
	}}, nil)
	g.open()
	for id := range 50 {
		g.write(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"echo","_meta":{"progressToken":"t"}}}`, id+1))
		for i := range 3 {
			g.want(fmt.Sprintf(`"params":{"progressToken":"t","progress":%d}`, i))
		}
		g.want(fmt.Sprintf(`"id":%d,"result":`, id+1))
	}
}

// TestServeProgressDropped: the code that reads from the server reports progress, so
// it must not wait for a client that does not read.
func TestServeProgressDropped(t *testing.T) {
	reported := make(chan struct{})
	g := serve(t, &fakeLink{call: func(_ context.Context, r relay.Request) (*jsonrpc.Response, error) {
		for range 10 * clientQueue {
			r.Progress(progressParams{Progress: []byte("1")})
		}
		close(reported)
		return &jsonrpc.Response{ID: r.Message.ID, Result: []byte(`{"content":[]}`)}, nil
	}}, nil)
	g.open()
	g.write(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","_meta":{"progressToken":"t"}}}`)
	receive(t, "end of the reports", reported)
	for range 10 * clientQueue {
		if !strings.Contains(g.read(), "notifications/progress") {
			return // the answer
		}
	}
	t.Error("no answer")
}

func TestServeOptions(t *testing.T) {
	if err := Serve(context.Background(), ServeOptions{}); err == nil {
		t.Error("Serve works without anything")
	}
}
