// SPDX-License-Identifier: Apache-2.0

package signature

import (
	"errors"
	"io/fs"
	"math/rand/v2"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/abdullahkureshi/agentgate/rules"
)

// embeddedFiles returns a copy of the files of the embedded pack.
func embeddedFiles(t *testing.T) (fstest.MapFS, []string) {
	t.Helper()
	names, err := fs.Glob(rules.Injection(), "*.yaml")
	if err != nil || len(names) < 2 {
		t.Fatalf("%v %v", names, err)
	}
	out := fstest.MapFS{}
	for _, name := range names {
		data, err := fs.ReadFile(rules.Injection(), name)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = &fstest.MapFile{Data: data}
	}
	return out, names
}

// TestDamagedPack: a damaged file of the embedded pack gives either a whole pack
// or an error that names the file, and never a panic or a part of the pack.
func TestDamagedPack(t *testing.T) {
	t.Parallel()
	rnd := rand.New(rand.NewPCG(1, 2))
	refused := 0
	for range 50 {
		files, names := embeddedFiles(t)
		name := names[rnd.IntN(len(names))]
		data := append([]byte(nil), files[name].Data...)
		at := rnd.IntN(len(data))
		switch rnd.IntN(3) {
		case 0:
			data[at] = byte(rnd.Uint32())
		case 1:
			data = data[:at]
		case 2: // a part is missing
			data = append(data[:at:at], data[min(len(data), at+rnd.IntN(60)):]...)
		}
		files[name] = &fstest.MapFile{Data: data}
		p, err := Load(files)
		if err == nil {
			if p == nil || p.automaton == nil {
				t.Error("no error and no pack")
			}
			continue
		}
		refused++
		var le *LoadError
		if p != nil || !errors.As(err, &le) || le.File == "" || le.Reason == "" {
			t.Errorf("%s: %v %v", name, p, err)
		}
	}
	if refused < 25 {
		t.Errorf("only %d packs were refused", refused)
	}
}

func TestUnusualFiles(t *testing.T) {
	for name, text := range map[string]string{
		"deep list":     "rules: " + strings.Repeat("[", 100_000),
		"deep map":      strings.Repeat("{a: ", 20_000),
		"aliases":       "a: &a [x,x]\nb: &b [*a,*a]\nrules: [*b]",
		"UTF-16":        "\xff\xfer\x00u\x00l\x00e\x00s\x00:\x00",
		"NUL":           "rules:\x00",
		"tab":           "rules:\n\t- id: x",
		"binary":        "\x00\x01\x02",
		"merge key":     "rules:\n  - <<: {id: x}",
		"comment only":  "# nothing",
		"null":          "null",
		"tag":           "rules: !!python/object x",
		"not a number":  "rules: .nan",
		"large number":  "rules: 1e999",
		"same rule IDs": "", // filled below
	} {
		t.Run(name, func(t *testing.T) {
			files, _ := embeddedFiles(t)
			if text == "" {
				text = string(files["role.yaml"].Data)
			}
			files["zz.yaml"] = &fstest.MapFile{Data: []byte(text)}
			p, err := Load(files)
			if p != nil || err == nil || !strings.HasPrefix(err.Error(), "rule pack: zz.yaml: ") {
				t.Errorf("Load = %v, %v", p, err)
			}
		})
	}
}
