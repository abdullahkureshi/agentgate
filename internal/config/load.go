// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// MaxFileSize is the largest configuration file Load reads (1 MiB).
const MaxFileSize = 1 << 20

// loader holds the dependencies of Load so tests can replace them.
type loader struct {
	now       func() time.Time
	lookupEnv func(string) (string, bool)
	maxSize   int64
	checkFile func(os.FileInfo) error // nil: no check
}

func defaultLoader() loader {
	return loader{now: time.Now, lookupEnv: os.LookupEnv, maxSize: MaxFileSize}
}

// Load reads, validates and returns the configuration in the file at path.
// Defaults are applied and secret references are expanded from the
// environment. Any problem is an error: a *ValidationError when the content
// is invalid (it lists every problem with its field path), or a plain error
// when the file cannot be read.
func Load(path string) (*Config, error) {
	return defaultLoader().load(path)
}

// LoadStdio is Load for a gateway process that serves one stdio upstream. It
// expands only the secrets of that upstream and the ones outside upstreams, so a
// gateway for one server does not need the tokens of the others. server may be
// empty when there is exactly one stdio upstream. On Unix, a file that everyone
// can write is an error, because it names a program to run.
func LoadStdio(path, server string) (*Config, Upstream, error) {
	return defaultLoader().loadStdio(path, server)
}

func (l loader) load(path string) (*Config, error) {
	data, err := l.readFile(path)
	if err != nil {
		return nil, err
	}
	return l.parse(path, data)
}

func (l loader) loadStdio(path, server string) (*Config, Upstream, error) {
	l.checkFile = notWorldWritable
	data, err := l.readFile(path)
	if err != nil {
		return nil, Upstream{}, err
	}
	return l.parseStdio(path, data, server)
}

func (l loader) parseStdio(file string, data []byte, server string) (*Config, Upstream, error) {
	chosen := 0
	cfg, err := l.parseFor(file, data, func(c *Config, errs *errorList) (func(int) bool, bool) {
		var ok bool
		chosen, ok = chooseStdio(c.Upstreams, server, errs)
		return func(i int) bool { return ok && i == chosen }, ok
	})
	if err != nil {
		return nil, Upstream{}, err
	}
	return cfg, cfg.Upstreams[chosen], nil
}

// chooseStdio returns the index of the stdio upstream named server, or of the
// only one when server is empty.
func chooseStdio(ups []Upstream, server string, errs *errorList) (int, bool) {
	path := []string{"upstreams"}
	var names []string
	found := -1
	for i, u := range ups {
		if u.Transport == TransportStdio {
			names = append(names, u.Name)
			found = i
		}
		if server != "" && u.Name == server {
			if u.Transport != TransportStdio {
				errs.add(append(path, strconv.Itoa(i), "transport"), "this version can run only stdio upstreams with agentgate stdio")
				return 0, false
			}
			return i, true
		}
	}
	switch {
	case server != "":
		errs.add(path, fmt.Sprintf("no upstream has the name %q given with --server", server))
	case len(names) == 0:
		errs.add(path, "none has transport stdio")
	case len(names) > 1:
		errs.add(path, "several have transport stdio; choose one with --server: "+strings.Join(names, ", "))
	default:
		return found, true
	}
	return 0, false
}

// notWorldWritable returns an error when everyone can write the file. The mode
// says nothing on Windows.
func notWorldWritable(fi os.FileInfo) error {
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("everyone can write the file (mode %04o), and it names the program to run", fi.Mode().Perm())
	}
	return nil
}

// readFile reads at most l.maxSize bytes and fails on larger files.
func (l loader) readFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator chooses the config path.
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer func() { _ = f.Close() }()
	if l.checkFile != nil {
		fi, err := f.Stat()
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		if err := l.checkFile(fi); err != nil {
			return nil, &ValidationError{File: path, Problems: []FieldError{{Reason: err.Error()}}}
		}
	}

	data, err := io.ReadAll(io.LimitReader(f, l.maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	if int64(len(data)) > l.maxSize {
		return nil, fmt.Errorf("config: %s is larger than the limit of %d bytes", path, l.maxSize)
	}
	return data, nil
}

// parse validates data in passes: agent keys in the raw text and YAML syntax,
// then the JSON Schema and the placement of ${...} references, then strict
// decoding, defaults, secret expansion and the cross-field checks.
func (l loader) parse(file string, data []byte) (*Config, error) {
	return l.parseFor(file, data, func(*Config, *errorList) (func(int) bool, bool) {
		return func(int) bool { return true }, true
	})
}

// parseFor is parse for some of the upstreams: choose returns which ones need
// their secrets, and false when it added a problem instead.
func (l loader) parseFor(file string, data []byte, choose func(*Config, *errorList) (func(int) bool, bool)) (*Config, error) {
	var errs errorList
	findAgentKeys(data, &errs)
	doc, err := decodeYAML(data)
	if err != nil {
		errs.add(nil, err.Error())
		return nil, errs.asError(file)
	}

	before := len(errs)
	tree := errs.toJSONValue(doc, nil)
	if len(errs) == before {
		errs.addAll(validateSchema(tree))
		checkStrings(tree, nil, &errs)
	}
	if len(errs) > 0 {
		return nil, errs.asError(file)
	}

	cfg, problem := decodeStrict(tree)
	if problem != nil {
		errs.addAll([]FieldError{*problem})
		return nil, errs.asError(file)
	}
	applyDefaults(cfg)
	if used, ok := choose(cfg, &errs); ok {
		l.expandSecrets(cfg, used, &errs)
	}
	validateSemantics(cfg, l.now(), &errs)
	if len(errs) > 0 {
		return nil, errs.asError(file)
	}
	return cfg, nil
}

// decodeYAML parses exactly one YAML document.
func decodeYAML(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file is empty")
		}
		if strings.Contains(err.Error(), "unknown anchor") {
			// The parser names the alias, which can be an unquoted secret.
			// It is the only syntax error that quotes the document.
			return nil, errors.New("invalid YAML: unknown alias; aliases are not supported, and a value that starts with * must be quoted")
		}
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("the file must contain exactly one YAML document")
	}
	if len(doc.Content) == 0 {
		return nil, errors.New("the file is empty")
	}
	return doc.Content[0], nil
}

// toJSONValue converts a YAML node into the value encoding/json would
// produce (map[string]any, []any, string, json.Number, bool, nil). Anchors,
// aliases, merge keys, non-string keys and duplicate keys are rejected.
// Problems are added to errs.
func (errs *errorList) toJSONValue(n *yaml.Node, path []string) any {
	if n.Anchor != "" {
		errs.add(path, "YAML anchors and aliases are not supported")
		return nil
	}
	switch n.Kind {
	case yaml.MappingNode:
		obj := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" {
				if k.Tag == "!!merge" {
					errs.add(path, "YAML merge keys (<<) are not supported")
				} else {
					errs.add(path, "mapping keys must be strings")
				}
				continue
			}
			if _, dup := obj[k.Value]; dup {
				errs.add(append(path, k.Value), "duplicate key")
				continue
			}
			obj[k.Value] = errs.toJSONValue(v, append(path, k.Value))
		}
		return obj
	case yaml.SequenceNode:
		arr := make([]any, 0, len(n.Content))
		for i, item := range n.Content {
			arr = append(arr, errs.toJSONValue(item, append(path, strconv.Itoa(i))))
		}
		return arr
	case yaml.ScalarNode:
		return errs.scalar(n, path)
	default: // yaml.AliasNode; documents are unwrapped by decodeYAML.
		errs.add(path, "YAML anchors and aliases are not supported")
		return nil
	}
}

func (errs *errorList) scalar(n *yaml.Node, path []string) any {
	switch n.Tag {
	case "!!str", "!!timestamp":
		return n.Value
	case "!!null":
		return nil
	case "!!bool":
		var b bool
		if err := n.Decode(&b); err != nil {
			errs.add(path, "invalid boolean")
			return nil
		}
		return b
	case "!!int":
		var i int64
		if err := n.Decode(&i); err != nil {
			errs.add(path, "integer out of range")
			return nil
		}
		return json.Number(strconv.FormatInt(i, 10))
	case "!!float":
		var f float64
		if err := n.Decode(&f); err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			errs.add(path, "must be a finite number")
			return nil
		}
		if f == math.Trunc(f) && math.Abs(f) < 1<<53 {
			// The schema takes 1e6 as an integer, but encoding/json does
			// not decode "1e+06" into an int.
			return json.Number(strconv.FormatFloat(f, 'f', -1, 64))
		}
		return json.Number(strconv.FormatFloat(f, 'g', -1, 64))
	default:
		// The tag is not repeated: it can be an unquoted secret.
		errs.add(path, "unsupported YAML tag; a value that starts with ! must be quoted")
		return nil
	}
}

// decodeStrict decodes the validated tree into a Config that already holds
// the defaults. The schema rejects everything that cannot be decoded, so a
// problem here means that the schema and Config disagree. Decoder messages
// can quote the document, so they are not passed on.
func decodeStrict(tree any) (*Config, *FieldError) {
	undecodable := &FieldError{Reason: "cannot decode configuration: a value or key does not have the expected form"}
	raw, err := json.Marshal(tree)
	if err != nil {
		return nil, undecodable
	}
	cfg := defaults()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return nil, &FieldError{
				Path:   formatPath(strings.Split(typeErr.Field, ".")),
				Reason: "has the wrong type or is out of range",
			}
		}
		return nil, undecodable
	}
	return &cfg, nil
}

// expandSecrets replaces every secret reference with the value of its
// environment variable, for upstreams only when used says so. Error messages
// name the variable, never a value.
func (l loader) expandSecrets(c *Config, used func(upstream int) bool, errs *errorList) {
	for i := range c.Upstreams {
		if !used(i) {
			continue
		}
		u, at := &c.Upstreams[i], []string{"upstreams", strconv.Itoa(i)}
		l.expand(&u.Token, append(at, "token"), errs)
		for name, s := range u.Env {
			l.expand(&s, []string{at[0], at[1], "env", name}, errs)
			u.Env[name] = s
		}
	}
	if c.Approvals != nil {
		l.expand(&c.Approvals.WebhookURL, []string{"approvals", "webhook_url"}, errs)
		l.expand(&c.Approvals.SigningSecret, []string{"approvals", "signing_secret"}, errs)
	}
}

func (l loader) expand(s *Secret, path []string, errs *errorList) {
	if !s.IsSet() {
		return
	}
	v, ok := l.lookupEnv(s.env)
	switch {
	case !ok:
		errs.add(path, fmt.Sprintf("environment variable %s is not set", s.env))
	case v == "":
		errs.add(path, fmt.Sprintf("environment variable %s is empty", s.env))
	default:
		s.value = &v
	}
}
