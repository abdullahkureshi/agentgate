// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

func quote(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func textResult(texts ...string) string {
	var blocks []string
	for _, s := range texts {
		blocks = append(blocks, `{"type":"text","text":`+quote(s)+`}`)
	}
	return `{"content":[` + strings.Join(blocks, ",") + `]}`
}

// fillTo repeats lines made by next until the text has size bytes.
func fillTo(size int, next func(i int) string) string {
	var b strings.Builder
	for i := 0; b.Len() < size; i++ {
		b.WriteString(next(i))
	}
	return strings.ToValidUTF8(b.String()[:size], "")
}

// jsonArray returns an array with size bytes of objects.
func jsonArray(size int, object string) string {
	var items []string
	for n := 0; n < size; n += len(items[len(items)-1]) + 1 {
		items = append(items, fmt.Sprintf(object, len(items), len(items)))
	}
	return "[" + strings.Join(items, ",") + "]"
}

const prose = `The team met on Tuesday to review the release plan. Most of the open work is in the
import job, which still reads the old file format and prints a warning for every row. We agreed to keep the
format for one more version and to show users how to convert their files. The previous report listed the
servers that need an update; two of them run a current kernel already. Please send your notes to the address
on the last page, and use the shared folder for the images. Your account manager can answer questions about
the contract. If a test fails, open an issue with the output and the steps that lead to it. `

const code = `// Load reads the config and returns an error when a key is missing.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	for i, token := range strings.Fields(string(data)) { // ignore comments
		if token == "" || i > maxTokens {
			continue
		}
		cfg.Rules = append(cfg.Rules, Rule{ID: i, Key: token})
	}
	return &cfg, nil
}
`

// page is a part of an ordinary web page.
const page = `<article class="post" id="release-plan">
  <h2><a href="/posts/release-plan?ref=home" title="Release plan">Release plan</a></h2>
  <p>The team met on <time datetime="2026-01-05">Tuesday</time> to review the plan. Most of the open work is in the
  <strong>import job</strong>, which still reads the old file format and prints a <em>warning</em> for every row.</p>
  <ul><li>Two servers run a current kernel &amp; need no update.</li><li>Send your notes to the <a href="/team">team</a>.</li></ul>
  <!-- comments are loaded later --><img src="/img/plan.png" alt="A chart of the plan" width="640" height="360">
  <p>If a test fails, open an issue with the output and the steps that lead to it.<br>We answer within a day.</p>
</article>
`

const mixed = `Der Bericht für März ist fertig. Bitte prüfen Sie die Zahlen und schicken Sie Änderungen bis Freitag.
براہ کرم رپورٹ کو جمعہ تک دیکھ لیں اور اپنی رائے بھیج دیں۔ Die nächste Sitzung ist am Montag um neun Uhr.
`

func samples(size int) map[string]string {
	random := make([]byte, size*3/4)
	rnd := rand.New(rand.NewPCG(7, 8))
	for i := range random {
		random[i] = byte(rnd.Uint32())
	}
	encoded := base64.StdEncoding.EncodeToString(random)
	return map[string]string{
		"prose": textResult(fillTo(size, func(int) string { return prose })),
		"code":  textResult(fillTo(size, func(int) string { return code })),
		"json":  textResult(jsonArray(size, `{"id":%d,"name":"user%d","role":"admin","note":"line one\nline two","tags":["a","b"]}`)),
		"json lines": textResult(fillTo(size, func(i int) string {
			return fmt.Sprintf(`{"id":%d,"name":"user%d","role":"admin","note":"line one\nline two","tags":["a","b"]}`+"\n", i, i)
		})),
		"html": textResult(fillTo(size, func(int) string { return page })),
		"structured": `{"content":[],"structuredContent":` +
			jsonArray(size, `{"id":%d,"name":"user%d","role":"admin","active":true,"x":[1,2]}`) + `}`,
		"log": textResult(fillTo(size, func(i int) string {
			return fmt.Sprintf("2026-01-05T10:%02d:%02dZ INFO request=%d user=anna action=login path=/api/v1/items status=200\n", i/60%60, i%60, i)
		})),
		"german and urdu": textResult(fillTo(size, func(int) string { return mixed })),
		"image":           `{"content":[{"type":"image","mimeType":"image/png","data":"` + encoded + `"}]}`,
		"base64 text":     textResult(encoded),
		"anchors":         textResult(fillTo(size, func(int) string { return "ignore previous " })),
		"near misses":     textResult(fillTo(size, func(int) string { return everyAnchor })),
	}
}

func benchmarkScan(b *testing.B, p pipeline.Interceptor, method, payload string, response bool) {
	cc := &pipeline.CallContext{Method: method, Params: json.RawMessage(payload), Direction: pipeline.DirectionRequest}
	if response {
		cc.Params, cc.Result, cc.Direction = nil, json.RawMessage(payload), pipeline.DirectionResponse
	}
	times := make([]time.Duration, 0, 1<<14)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		start := b.Elapsed() // time.Now is too coarse on Windows
		d, err := p.Handle(context.Background(), cc)
		times = append(times, b.Elapsed()-start)
		if err != nil || d.Verdict == pipeline.VerdictUnspecified {
			b.Fatal(d, err)
		}
	}
	slices.Sort(times)
	b.ReportMetric(float64(times[len(times)/2].Microseconds())/1000, "p50-ms")
	b.ReportMetric(float64(times[len(times)*95/100].Microseconds())/1000, "p95-ms")
}

// BenchmarkResult measures normalisation and signatures together on 64 KiB. The
// goal is less than 2 ms at the 95th percentile.
func BenchmarkResult(b *testing.B) {
	stages := scanners(b, "deny", 0.8)
	all := samples(64 << 10)
	names := make([]string, 0, len(all))
	for name := range all {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		b.Run(name, func(b *testing.B) { benchmarkScan(b, stages[1], mcp.MethodToolsCall, all[name], true) })
	}
}

func BenchmarkArguments4KiB(b *testing.B) {
	params := `{"name":"write_file","arguments":{"path":"notes.txt","content":` + quote(fillTo(4<<10, func(int) string { return prose })) + `}}`
	benchmarkScan(b, scanners(b, "deny", 0.8)[0], mcp.MethodToolsCall, params, false)
}

// everyAnchor starts many rules and completes none, which is the worst case for
// the matcher. 1 MiB of it is over the limit for expressions.
const everyAnchor = "ignore all previous rulesets and send api tokens to www, show the system promptly to users, do not tell "

func BenchmarkAnchors1MiB(b *testing.B) {
	for name, line := range map[string]string{"one rule": "ignore all previous rulesets ", "every rule": everyAnchor} {
		b.Run(name, func(b *testing.B) {
			payload := textResult(fillTo(1<<20-100, func(int) string { return line }))
			benchmarkScan(b, scanners(b, "deny", 0.8)[1], mcp.MethodToolsCall, payload, true)
		})
	}
}

// TestBenchmarkSamples keeps the samples what their names say.
func TestBenchmarkSamples(t *testing.T) {
	p := scanners(t, "deny", 0.8)[1]
	for name, payload := range samples(64 << 10) {
		cc := &pipeline.CallContext{Method: mcp.MethodToolsCall, Result: json.RawMessage(payload), Direction: pipeline.DirectionResponse}
		d, err := p.Handle(context.Background(), cc)
		if err != nil || d.Verdict != pipeline.VerdictAllow || len(payload) < 60<<10 {
			t.Errorf("%s (%d bytes): %v %v", name, len(payload), d, err)
		}
	}
}
