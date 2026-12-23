// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
)

type benchAudit struct{}

func (benchAudit) Name() string                                        { return "audit" }
func (benchAudit) Ready(context.Context) error                         { return nil }
func (benchAudit) Record(context.Context, *CallContext, Outcome) error { return nil }

// BenchmarkRun measures the pipeline without real stages. The target of
// ADR-004 is under 5 µs for an empty pipeline.
func BenchmarkRun(b *testing.B) {
	for _, c := range []struct{ name, result string }{
		{"empty", `{}`},
		{"result-64KiB", `{"content":[{"type":"text","text":"` + strings.Repeat("a", 64<<10) + `"}]}`},
	} {
		b.Run(c.name, func(b *testing.B) {
			p, err := New(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
				[]Interceptor{&fakeStage{name: "auth", stage: StageAuthenticate, fn: authenticate}}, []Recorder{benchAudit{}})
			if err != nil {
				b.Fatal(err)
			}
			raw := json.RawMessage(c.result)
			fwd := ForwarderFunc(func(context.Context, *CallContext) (json.RawMessage, error) { return raw, nil })
			cc := newCall()
			b.ReportAllocs()
			for b.Loop() {
				if out := p.Run(context.Background(), cc, fwd); !out.Allowed() {
					b.Fatal(out)
				}
			}
		})
	}
}
