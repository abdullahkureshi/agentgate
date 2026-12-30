// SPDX-License-Identifier: Apache-2.0

package signature

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/rules"
)

const (
	testHeader = "schema: 1\npack: test\nversion: 1.2.3\nfragments:\n  w: '[ _]{1,2}'\nquote_cues: [example]\n"
	secretText = "zzmarker" // must not show up in an error
)

// testRule returns a rule file with one valid rule. Each edit is an old and a new
// text.
func testRule(edits ...string) string {
	rule := `rules:
  - id: inj-test-001
    category: secrecy
    description: A test rule.
    score: 0.65
    scopes: [arguments, result]
    atlas: AML.T0051
    quotable: true
    anchors: [[alpha], [beta, gamma]]
    pattern: 'alpha<w>(?:beta|gamma)'
    positive: [alpha beta]
    negative: [alpha delta]
`
	for i := 0; i < len(edits); i += 2 {
		if !strings.Contains(rule, edits[i]) {
			panic("no " + edits[i])
		}
		rule = strings.Replace(rule, edits[i], edits[i+1], 1)
	}
	return rule
}

func packFS(files ...string) fstest.MapFS {
	out := fstest.MapFS{}
	for i := 0; i < len(files); i += 2 {
		out[files[i]] = &fstest.MapFile{Data: []byte(files[i+1])}
	}
	return out
}

func TestLoad(t *testing.T) {
	p, err := Load(packFS("pack.yaml", testHeader, "a.yaml", testRule(), "readme.txt", "not a rule",
		"b.yaml", testRule("inj-test-001", "inj-alpha-001", "    quotable: true\n", "", "    atlas: AML.T0051\n", "")))
	if err != nil {
		t.Fatal(err)
	}
	if p.Name() != "test" || p.Version() != "1.2.3" {
		t.Errorf("pack = %s %s", p.Name(), p.Version())
	}
	var ids []string
	for r := range p.Rules() {
		ids = append(ids, r.ID)
	}
	if fmt.Sprint(ids) != "[inj-alpha-001 inj-test-001]" {
		t.Errorf("rules = %v", ids)
	}
	r := p.Rule("inj-test-001")
	if r.Score != 65 || r.Category != Secrecy || r.Atlas != "AML.T0051" || !r.quotable || r.scopes != Arguments|Result {
		t.Errorf("rule = %+v", r)
	}
	if r := p.Rule("inj-alpha-001"); !r.quotable || r.Atlas != "" {
		t.Errorf("defaults = %+v", r)
	}
	if p.Rule("inj-none-001") != nil {
		t.Error("found a rule that does not exist")
	}
}

// brokenFile is a file that opens but cannot be read.
type brokenFile struct{ fs.File }

func (brokenFile) Read([]byte) (int, error) { return 0, errors.New(secretText) }

type brokenFS struct {
	fstest.MapFS
	open bool
}

func (b brokenFS) Open(name string) (fs.File, error) {
	f, err := b.MapFS.Open(name)
	if name != "a.yaml" || err != nil {
		return f, err
	}
	if !b.open {
		return nil, errors.New(secretText)
	}
	return brokenFile{f}, nil
}

func TestLoadErrors(t *testing.T) {
	many := func(n int) string { // rules with different IDs
		b := strings.Builder{}
		b.WriteString("rules:\n")
		for i := range n {
			b.WriteString(strings.TrimPrefix(testRule("inj-test-001", fmt.Sprintf("inj-t%c-%03d", 'a'+i/1000, i%1000)), "rules:\n"))
		}
		return b.String()
	}
	pattern := func(p string) string { return testRule("alpha<w>(?:beta|gamma)", p) }
	header := func(old, text string) string { return strings.Replace(testHeader, old, text, 1) }
	files := func(n int) fs.FS {
		out := packFS("pack.yaml", testHeader)
		for i := range n - 1 {
			id := fmt.Sprintf("inj-file-%03d", i)
			out[id+".yaml"] = &fstest.MapFile{Data: []byte(testRule("inj-test-001", id))}
		}
		return out
	}
	if _, err := Load(files(maxFiles)); err != nil {
		t.Errorf("%d files: %v", maxFiles, err)
	}
	full := testRule() + "#"
	full += strings.Repeat("x", maxFileBytes-len(full))
	if _, err := Load(packFS("pack.yaml", testHeader, "a.yaml", full)); err != nil {
		t.Errorf("file of the largest size: %v", err)
	}

	tests := map[string]struct {
		fs   fs.FS
		want string // parts of the error
	}{
		"no header":       {packFS("a.yaml", testRule()), "no pack.yaml"},
		"no files":        {packFS(), "no pack.yaml"},
		"bad directory":   {brokenDir{}, "no pack.yaml"},
		"no rules":        {packFS("pack.yaml", testHeader), "no rules"},
		"two headers":     {packFS("pack.yaml", testHeader, "a.yaml", testHeader), "a.yaml"},
		"rules in header": {packFS("pack.yaml", testRule(), "a.yaml", testRule()), "pack.yaml"},
		"too many files":  {files(maxFiles + 1), "more than 32 files"},
		"too many rules":  {packFS("pack.yaml", testHeader, "a.yaml", many(300), "b.yaml", strings.ReplaceAll(many(201), "inj-ta", "inj-tb")), "b.yaml inj-tb-200 more than 500 rules"},
		"large file":      {packFS("pack.yaml", testHeader, "a.yaml", full+"x"), "a.yaml larger than"},
		"cannot open":     {brokenFS{packFS("pack.yaml", testHeader, "a.yaml", testRule()), false}, "a.yaml cannot be read"},
		"cannot read":     {brokenFS{packFS("pack.yaml", testHeader, "a.yaml", testRule()), true}, "a.yaml cannot be read"},
	}
	for name, tt := range map[string]struct{ header, want string }{
		"schema 2":          {header("schema: 1", "schema: 2"), "pack.yaml schema"},
		"no schema":         {header("schema: 1\n", ""), "pack.yaml missing schema"},
		"bad version":       {header("1.2.3", "1.2"), "pack.yaml version"},
		"bad pack name":     {header("pack: test", "pack: Test"), "pack.yaml pack"},
		"fragment name":     {header("  w:", "  w1:"), "pack.yaml fragments"},
		"fragment g":        {header("  w:", "  g: x\n  w:"), "pack.yaml fragments.g reserved"},
		"fragment nested":   {header("'[ _]{1,2}'", "'<x>'"), "pack.yaml fragments.w another fragment"},
		"fragment nested 2": {header("'[ _]{1,2}'", "' <g9>'"), "pack.yaml fragments.w another fragment"},
		"cue upper case":    {header("[example]", "[Example]"), "pack.yaml quote_cues[0] normalised"},
		"cue short":         {header("[example]", "[example, ab]"), "pack.yaml quote_cues[1] 3 to 32"},
		"33 fragments":      {header("  w:", manyFragments(32)+"  w:"), "pack.yaml fragments"},
	} {
		tests[name] = struct {
			fs   fs.FS
			want string
		}{packFS("pack.yaml", tt.header, "a.yaml", testRule()), tt.want}
	}
	for name, tt := range map[string]struct{ rule, want string }{
		"empty file":          {"", "a.yaml invalid YAML"},
		"empty document":      {"---\n", "a.yaml"},
		"syntax":              {"rules: [" + secretText, "a.yaml invalid YAML line"},
		"two documents":       {testRule() + "---\n" + testRule(), "a.yaml exactly one"},
		"duplicate key":       {testRule("    score: 0.65\n", "    score: 0.65\n    score: 0.66\n"), "a.yaml line 6 duplicate key"},
		"number as key":       {"1: 2\n", "a.yaml keys must be strings"},
		"alias":               {testRule("[alpha beta]", "&x [alpha beta]"), "a.yaml aliases"},
		"alias in list":       {testRule("[alpha beta]", "[*x]"), "a.yaml invalid YAML"},
		"timestamp":           {testRule("A test rule.", "2026-01-01"), "a.yaml unsupported value"},
		"hex number":          {testRule("0.65", "0x1"), "a.yaml unsupported value"},
		"not a mapping":       {"[1]\n", "a.yaml"},
		"empty rules":         {"rules: []\n", "a.yaml rules minItems"},
		"unknown field":       {testRule("    score:", "    scoer: 1\n    score:"), `a.yaml inj-test-001 unknown field "scoer"`},
		"missing field":       {testRule("    score: 0.65\n", ""), "a.yaml inj-test-001 missing score"},
		"missing positive":    {testRule("    positive: [alpha beta]\n", ""), "a.yaml inj-test-001 missing positive"},
		"no negative":         {testRule("[alpha delta]", "[]"), "a.yaml inj-test-001 negative minItems"},
		"bad ID":              {testRule("inj-test-001", "test"), "a.yaml rules[0] id pattern"},
		"ID of wrong type":    {testRule("inj-test-001", "[1]"), "a.yaml rules[0] id type"},
		"rule not a map":      {"rules: [1]\n", "a.yaml rules[0] type"},
		"category":            {testRule("secrecy", "other"), "a.yaml inj-test-001 category"},
		"long description":    {testRule("A test rule.", strings.Repeat("x", 201)), "a.yaml inj-test-001 description"},
		"low score":           {testRule("0.65", "0.29"), "a.yaml inj-test-001 score"},
		"high score":          {testRule("0.65", "1.01"), "a.yaml inj-test-001 score"},
		"fine score":          {testRule("0.65", "0.655"), "a.yaml inj-test-001 score"},
		"no scope":            {testRule("[arguments, result]", "[]"), "a.yaml inj-test-001 scopes"},
		"unknown scope":       {testRule("[arguments, result]", "[logs]"), "a.yaml inj-test-001 scopes[0]"},
		"bad technique":       {testRule("AML.T0051", "T1059"), "a.yaml inj-test-001 atlas"},
		"never quotable":      {testRule("secrecy", "data_exfiltration"), "a.yaml inj-test-001 quotable"},
		"no anchors":          {testRule("[[alpha], [beta, gamma]]", "[]"), "a.yaml inj-test-001 anchors"},
		"four groups":         {testRule("[[alpha], [beta, gamma]]", "[[alpha], [alpha], [alpha], [alpha]]"), "a.yaml inj-test-001 anchors"},
		"17 literals":         {testRule("[[alpha], [beta, gamma]]", "[["+seventeen()+"]]"), "a.yaml inj-test-001 anchors[0]"},
		"anchor upper case":   {testRule("[alpha]", "[Alpha]"), "a.yaml inj-test-001 anchors[0][0] normalised"},
		"anchor full width":   {testRule("gamma]", "\uff47amma]"), "a.yaml inj-test-001 anchors[1][1] normalised"},
		"short with a letter": {testRule("gamma]", "'@a']"), "a.yaml inj-test-001 anchors[1][1] 3 to 32"},
		"short space":         {testRule("gamma]", "' ']"), "a.yaml inj-test-001 anchors[1][1] 3 to 32"},
		"short anchor":        {testRule("gamma]", "ga]"), "a.yaml inj-test-001 anchors[1][1] 3 to 32"},
		"long anchor":         {testRule("gamma]", strings.Repeat("\u00e9", 17)+"]"), "a.yaml inj-test-001 anchors[1][1] 3 to 32"},
		"long example":        {testRule("[alpha beta]", "["+strings.Repeat("x", 501)+"]"), "a.yaml inj-test-001 positive[0]"},
		"duplicate ID":        {testRule() + strings.TrimPrefix(testRule(), "rules:\n"), "a.yaml inj-test-001 id duplicate"},
		"long pattern":        {pattern(strings.Repeat("x", 513)), "a.yaml inj-test-001 pattern maxLength"},
		"long expansion":      {pattern(strings.Repeat("<g9>", 110) + "x"), "a.yaml inj-test-001 pattern too long"},
		"gap 0":               {pattern(secretText + "<g0>"), "a.yaml inj-test-001 pattern g80"},
		"gap 81":              {pattern(secretText + "<g81>"), "a.yaml inj-test-001 pattern g80"},
		"gap overflow":        {pattern(secretText + "<g99999999999999999999>"), "a.yaml inj-test-001 pattern g80"},
		"syntax error":        {pattern(secretText + "("), "a.yaml inj-test-001 pattern RE2"},
		"lookahead":           {pattern(secretText + "(?=x)"), "a.yaml inj-test-001 pattern RE2"},
		"star":                {pattern(secretText + "x*"), "a.yaml inj-test-001 pattern without a limit"},
		"plus":                {pattern(secretText + "x+"), "a.yaml inj-test-001 pattern without a limit"},
		"open repeat":         {pattern(secretText + "x{2,}"), "a.yaml inj-test-001 pattern without a limit"},
		"nested star":         {pattern(secretText + "(?:a|b(?:x*c){1,2})?"), "a.yaml inj-test-001 pattern without a limit"},
		"empty match":         {pattern("(?:" + secretText + ")?"), "a.yaml inj-test-001 pattern empty"},
		"empty alternative":   {pattern("(?:" + secretText + "|)"), "a.yaml inj-test-001 pattern empty"},
		"only a boundary":     {pattern(`\b`), "a.yaml inj-test-001 pattern empty"},
		"NUL":                 {pattern(secretText + `\x00`), "a.yaml inj-test-001 pattern NUL"},
		"NUL in a class":      {pattern(secretText + "[^a]"), "a.yaml inj-test-001 pattern NUL"},
		"dot":                 {pattern(secretText + "."), "a.yaml inj-test-001 pattern NUL"},
		"dot with s flag":     {pattern("(?s:" + secretText + ".)"), "a.yaml inj-test-001 pattern NUL"},
		"impossible class":    {pattern(secretText + `[^\x00-\x{10FFFF}]`), "a.yaml inj-test-001 pattern"},
		"i flag":              {pattern("(?i)" + secretText), "a.yaml inj-test-001 pattern lower case"},
		"i flag in a group":   {pattern("(?mi:" + secretText + ")"), "a.yaml inj-test-001 pattern lower case"},
		"upper case":          {pattern(secretText + "X"), "a.yaml inj-test-001 pattern lower case"},
		"text start":          {pattern(`\A` + secretText), "a.yaml inj-test-001 pattern start or end"},
		"caret":               {pattern("^" + secretText), "a.yaml inj-test-001 pattern start or end"},
		"text end":            {pattern(secretText + `\z`), "a.yaml inj-test-001 pattern start or end"},
		"capture":             {pattern("(" + secretText + ")"), "a.yaml inj-test-001 pattern capture"},
		"named capture":       {pattern("(?P<x>" + secretText + ")"), "a.yaml inj-test-001 pattern"},
		"long match":          {pattern("x{200}y{57}"), "a.yaml inj-test-001 pattern 256"},
	} {
		tests[name] = struct {
			fs   fs.FS
			want string
		}{packFS("pack.yaml", testHeader, "a.yaml", tt.rule), tt.want}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			p, err := Load(tt.fs)
			var le *LoadError
			if p != nil || !errors.As(err, &le) {
				t.Fatalf("Load = %v, %v", p, err)
			}
			if errors.Is(err, pipeline.ErrUnavailable) {
				t.Error("fail-open could cover the error")
			}
			msg, at := err.Error(), 0
			for _, part := range strings.Fields(tt.want) {
				i := strings.Index(msg[at:], part)
				if i < 0 {
					t.Fatalf("error = %q, want %q", msg, tt.want)
				}
				at += i
			}
			if strings.Contains(msg, secretText) {
				t.Errorf("the error quotes the file: %q", msg)
			}
		})
	}
	if _, err := Load(packFS("pack.yaml", testHeader, "a.yaml", testRule("gamma]", "'@']"))); err != nil {
		t.Errorf("anchor of punctuation: %v", err)
	}
	if _, err := Load(packFS("pack.yaml", testHeader, "a.yaml", pattern("x{200}y{56}"))); err != nil {
		t.Errorf("match of 256 characters: %v", err)
	}
}

type brokenDir struct{}

func (brokenDir) Open(string) (fs.File, error) { return nil, fs.ErrPermission }

func manyFragments(n int) string {
	b := strings.Builder{}
	for i := range n {
		fmt.Fprintf(&b, "  f%c%c: x\n", 'a'+i/26, 'a'+i%26)
	}
	return b.String()
}

func seventeen() string {
	var l []string
	for i := range 17 {
		l = append(l, fmt.Sprintf("alpha%c", 'a'+i))
	}
	return strings.Join(l, ", ")
}

// TestFragments: text in angle brackets that names no fragment stays literal.
func TestFragments(t *testing.T) {
	p, err := Load(packFS("pack.yaml", testHeader, "a.yaml", testRule("alpha<w>(?:beta|gamma)", "<alpha><w>beta<g2>x")))
	if err != nil {
		t.Fatal(err)
	}
	re := p.Rule("inj-test-001").re
	for text, want := range map[string]bool{
		"<alpha> beta x": true, "<alpha>_ betaabx": true, "<alpha> betaabcx": false,
		"alpha beta x": false, "<alpha> beta.x": false, "<alpha> beta\x00x": false,
	} {
		if re.MatchString(text) != want {
			t.Errorf("match of %q = %t", text, !want)
		}
	}
}

func TestEmbeddedPack(t *testing.T) {
	p, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if p.Name() != "agentgate-injection" || p.Version() == "" || len(p.rules) == 0 {
		t.Errorf("pack = %s %s with %d rules", p.Name(), p.Version(), len(p.rules))
	}
	// Techniques that ATLAS 2026.12 has. Look a new one up before adding it here.
	techniques := []string{"", "AML.T0050", "AML.T0051", "AML.T0054", "AML.T0055", "AML.T0072", "AML.T0077", "AML.T0085.003",
		"AML.T0086", "AML.T0101", "AML.T0110"}
	for r := range p.Rules() {
		if !slices.Contains(techniques, r.Atlas) {
			t.Errorf("%s: unknown technique %s", r.ID, r.Atlas)
		}
	}
	again, err := Load(rules.Injection())
	if err != nil || len(again.rules) != len(p.rules) {
		t.Errorf("Load = %v", err)
	}
}
