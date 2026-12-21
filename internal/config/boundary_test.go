// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strconv"
	"strings"
	"testing"
)

// checkLoad parses content. With want == "" it must load; otherwise it must
// fail with exactly the problem want (a prefix), without repeating value.
func checkLoad(t *testing.T, content, want, value string) *Config {
	t.Helper()
	cfg, err := testLoader(nil).parse("gateway.yaml", []byte(content))
	if want == "" {
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		return cfg
	}
	verr := mustValidationError(t, err)
	if len(verr.Problems) != 1 || !strings.HasPrefix(verr.Problems[0].String(), want) {
		t.Errorf("want exactly one problem, %q, in:\n%v", want, verr)
	}
	if value != "" && strings.Contains(verr.Error(), value) {
		t.Errorf("error repeats the value %q:\n%v", value, verr)
	}
	return nil
}

// TestFailOpenUntilBoundaries: startup is 2026-12-16T12:00:00Z (testNow).
func TestFailOpenUntilBoundaries(t *testing.T) {
	const (
		invalid = "fail_open.until: must be a valid date-time"
		past    = "fail_open.until: is in the past"
		tooFar  = "fail_open.until: must be at most 7 days after startup"
	)
	for until, want := range map[string]string{
		"2026-12-16T12:00:00.000000001Z": "",
		"2026-12-23T11:59:59.999999999Z": "",
		"2026-12-23T12:00:00Z":           "",
		"2026-12-23T12:00:00.000000001Z": tooFar,
		"2026-12-23T12:00:01Z":           tooFar,
		"2026-12-23T17:45:00+05:45":      "",
		"2026-12-23T17:45:01+05:45":      tooFar,
		"2026-12-23T04:00:00-08:00":      "",
		"2026-12-23T04:00:01-08:00":      tooFar,
		"2026-12-17T08:00:00+23:59":      past,
		"2028-02-29T00:00:00Z":           tooFar,
		"2026-12-17T08:00:01+24:00":      invalid,
		"2026-12-17T08:00:01-24:00":      invalid,
		"2026-12-17T08:00:01+01:60":      invalid,
		"2026-04-31T00:00:00Z":           invalid,
		"2026-11-31T00:00:00Z":           invalid,
		"2026-12-32T00:00:00Z":           invalid,
		"2026-12-00T00:00:00Z":           invalid,
		"2026-02-29T00:00:00Z":           invalid,
		"2026-02-30T00:00:00Z":           invalid,
		"2100-02-29T00:00:00Z":           invalid,
		"2026-12-17t08:00:01Z":           invalid,
		"2026-12-17T08:00:01z":           invalid,
		"2026-12-16T23:59:60.5Z":         invalid,
		"2026-12-17T08:01Z":              invalid,
		" 2026-12-17T08:00:01Z":          invalid,
		"12026-12-17T08:00:01Z":          invalid,
	} {
		t.Run(until, func(t *testing.T) {
			cfg := checkLoad(t, minimal+"fail_open: { enabled: true, reason: r, until: '"+until+"' }\n", want, until)
			if cfg != nil && !cfg.FailOpen.Active(testNow) {
				t.Error("fail_open not active at startup")
			}
		})
	}
}

func TestCallsPerMinuteBoundaries(t *testing.T) {
	const field = "limits.default.calls_per_minute: "
	for _, tt := range []struct {
		in, want string
		value    int
	}{
		{"1", "", 1},
		{"1.0", "", 1},
		{"1e6", "", 1_000_000},
		{"1e9", "", 1_000_000_000},
		{"1000000000", "", 1_000_000_000},
		{"1000000001", field + "must be at most 1000000000", 0},
		{"1.000000001e9", field + "must be at most 1000000000", 0},
		{"9223372036854775808", field + "integer out of range", 0},
		{"0", field + "must be at least 1", 0},
		{"-0.0", field + "must be at least 1", 0},
		{"-1", field + "must be at least 1", 0},
		{"-1e6", field + "must be at least 1", 0},
		{"1.5", field + "must be integer", 0},
		{"1e-1", field + "must be integer", 0},
		{".inf", field + "must be a finite number", 0},
		{"'5'", field + "must be integer", 0},
	} {
		t.Run(tt.in, func(t *testing.T) {
			cfg := checkLoad(t, minimal+"limits: { default: { calls_per_minute: "+tt.in+" } }\n", tt.want, "")
			if cfg != nil && cfg.Limits.Default.CallsPerMinute != tt.value {
				t.Errorf("calls_per_minute = %d, want %d", cfg.Limits.Default.CallsPerMinute, tt.value)
			}
		})
	}
}

func TestListenBoundaries(t *testing.T) {
	const (
		form  = "listen: must be host:port"
		port  = "listen: port must be a number from 1 to 65535"
		space = "listen: host must not contain spaces"
	)
	for listen, want := range map[string]string{
		"[::1]:8443":          "",
		"[::]:8443":           "",
		"[fe80::1%eth0]:8443": "",
		"gw.test:1":           "",
		"gw.test:65535":       "",
		"::1:8443":            form,
		"[::1]":               form,
		"gw.test":             form,
		"http://gw.test:80":   form,
		"gw.test:":            port,
		"[::1]:":              port,
		"gw.test:0":           port,
		"gw.test:65536":       port,
		"gw.test:-1":          port,
		"gw.test:https":       port,
		"gw.test: 80":         port,
		"gw.test:80\t":        port,
		"gw\ttest:80":         space,
		"gw.test\n:80":        space,
		"gw test:80":          space,
		"[:: 1]:80":           space,
		"gw\u3000test:80":     space,
	} {
		t.Run(listen, func(t *testing.T) {
			// A quoted Go string is also a valid YAML double-quoted string.
			checkLoad(t, minimal+"listen: "+strconv.QuoteToASCII(listen)+"\n", want, listen)
		})
	}
}

// TestBundleUserVariants: only the exact user git, without a password, in an
// ssh URL is not a credential.
func TestBundleUserVariants(t *testing.T) {
	const credentials = "policy.bundle: must not contain credentials"
	for bundle, want := range map[string]string{
		"ssh://git@git.test/p.git":                           "",
		"git+https://git.test/p@v1":                          "",
		"git+ssh://Git@git.test/p":                           credentials,
		"git+ssh://gi%74@git.test/p":                         credentials,
		"git+ssh://git%3A" + fakeSecret + "@git.test/p":      credentials,
		"git+ssh://deploy:" + fakeSecret + "@git.test/p":     credentials,
		"git+ssh://deploy@git.test/p":                        credentials,
		"git://git@git.test/p":                               credentials,
		"git+https://git:" + fakeSecret + "@git.test/p":      credentials,
		"git+https://x-token:" + fakeSecret + "@git.test/p/": credentials,
	} {
		t.Run(bundle, func(t *testing.T) {
			checkLoad(t, minimal+"policy: { bundle: '"+bundle+"' }\n", want, bundle)
		})
	}
}

func TestUpstreamURLCredentialVariants(t *testing.T) {
	const (
		query    = "upstreams[0].url: must not contain credentials in the query string"
		userInfo = "upstreams[0].url: must not contain credentials; use the token field"
		badQuery = "upstreams[0].url: has an invalid query string"
		badURL   = "upstreams[0].url: is not a valid URL"
	)
	for url, want := range map[string]string{
		"https://a.test/mcp?token_type=bearer":                 "",
		"https://a.test/mcp?page=2&page=3":                     "",
		"https://a.test/mcp?tokenizer=x&monkey=y&design=z":     "",
		"https://a.test/mcp#section":                           "",
		"https://[::1]:8443/mcp":                               "",
		"https://a.test/mcp?TOKEN=" + fakeSecret:               query,
		"https://a.test/mcp?Access-Token=" + fakeSecret:        query,
		"https://a.test/mcp?%54OKEN=" + fakeSecret:             query,
		"https://a.test/mcp?to%6ben=" + fakeSecret:             query,
		"https://a.test/mcp?%20token=" + fakeSecret:            query,
		"https://a.test/mcp?token=a&token=" + fakeSecret:       query,
		"https://a.test/mcp?page=1&page=2&Token=" + fakeSecret: query,
		"https://a.test/mcp??token=" + fakeSecret:              query,
		"https://a.test/mcp?page=1;token=" + fakeSecret:        badQuery,
		"https://u:" + fakeSecret + "@a.test/":                 userInfo,
		"https://" + fakeSecret + "@a.test/":                   userInfo,
		"https://a.test:" + fakeSecret + "/":                   badURL,
		"https://%zz" + fakeSecret + "/":                       badURL,
	} {
		t.Run(url, func(t *testing.T) {
			checkLoad(t, "upstreams:\n  - { name: a, transport: http, url: '"+url+"' }\n", want, fakeSecret)
		})
	}
}
