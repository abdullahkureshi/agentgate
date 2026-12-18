// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// secretFields lists the secret fields as path patterns; "*" matches any
// array index. Keep in sync with expandSecrets, doc.go, the schema
// ($defs/secretRef) and docs/configuration.md.
var secretFields = [][]string{
	{"upstreams", "*", "token"},
	{"approvals", "webhook_url"},
	{"approvals", "signing_secret"},
}

func isSecretField(path []string) bool {
	for _, pattern := range secretFields {
		if len(pattern) != len(path) {
			continue
		}
		match := true
		for i := range pattern {
			if pattern[i] != "*" && pattern[i] != path[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// checkEnvReferences rejects ${...} outside secret fields, so a secret
// cannot be pulled into a field that is logged or echoed. Keys are checked
// too.
func checkEnvReferences(v any, path []string, errs *errorList) {
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			p := append(append([]string(nil), path...), k)
			if strings.Contains(k, "${") {
				errs.add(path, "environment references (${...}) are not allowed in keys")
			}
			checkEnvReferences(child, p, errs)
		}
	case []any:
		for i, child := range v {
			checkEnvReferences(child, append(append([]string(nil), path...), strconv.Itoa(i)), errs)
		}
	case string:
		if strings.Contains(v, "${") && !isSecretField(path) {
			errs.add(path, "environment references (${...}) are allowed only in secret fields (upstreams[].token, approvals.webhook_url, approvals.signing_secret)")
		}
	}
}

// validateSemantics runs the checks the schema cannot express. It assumes
// the document matched the schema and defaults were applied, but it also
// re-checks the ranges a programmatically built Config could break.
func validateSemantics(c *Config, now time.Time, errs *errorList) {
	validateListen(c.Listen, errs)
	switch c.Mode {
	case ModeEnforce, ModeShadow:
	default:
		errs.add([]string{"mode"}, `must be "enforce" or "shadow"`)
	}
	validateUpstreams(c.Upstreams, errs)
	if c.Policy != nil {
		if hasCredentials(c.Policy.Bundle) {
			errs.add([]string{"policy", "bundle"}, "must not contain credentials; use a credential helper or a local path")
		}
	}
	validateDetectors(&c.Detectors, errs)
	if c.Approvals != nil {
		if c.Approvals.OnTimeout != DefaultOnTimeout {
			errs.add([]string{"approvals", "on_timeout"}, `must be "deny"`)
		}
		if c.RequestTimeoutSeconds <= c.Approvals.TimeoutSeconds {
			errs.add([]string{"request_timeout_seconds"}, fmt.Sprintf(
				"must be longer than approvals.timeout_seconds (%d), or a held call times out before its approval does",
				c.Approvals.TimeoutSeconds))
		}
	}
	validateFailOpen(c.FailOpen, now, errs)
}

func validateListen(listen string, errs *errorList) {
	path := []string{"listen"}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		errs.add(path, "must be host:port, for example 127.0.0.1:8443")
		return
	}
	if strings.ContainsFunc(host, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		errs.add(path, "host must not contain spaces")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		errs.add(path, "port must be a number from 1 to 65535")
	}
}

func validateUpstreams(ups []Upstream, errs *errorList) {
	first := make(map[string]int, len(ups))
	for i, u := range ups {
		at := func(field string) []string { return []string{"upstreams", strconv.Itoa(i), field} }
		if j, dup := first[u.Name]; dup {
			errs.add(at("name"), fmt.Sprintf("duplicate upstream name %q (also used by upstreams[%d])", u.Name, j))
		} else {
			first[u.Name] = i
		}
		switch u.Transport {
		case TransportHTTP:
			if u.URL == "" {
				errs.add(at("url"), "required when transport is http")
			} else {
				validateUpstreamURL(u.URL, at("url"), errs)
			}
			if len(u.Command) > 0 {
				errs.add(at("command"), "not allowed when transport is http; use url")
			}
		case TransportStdio:
			if len(u.Command) == 0 {
				errs.add(at("command"), "required when transport is stdio")
			}
			if u.URL != "" {
				errs.add(at("url"), "not allowed when transport is stdio; use command")
			}
			if u.Token.IsSet() {
				errs.add(at("token"), "not allowed when transport is stdio")
			}
		default:
			errs.add(at("transport"), `must be "http" or "stdio"`)
		}
	}
}

func validateUpstreamURL(raw string, path []string, errs *errorList) {
	u, err := url.Parse(raw)
	if err != nil {
		errs.add(path, "is not a valid URL")
		return
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		errs.add(path, "must be an http:// or https:// URL")
	}
	if u.Host == "" {
		errs.add(path, "must include a host")
	}
	if u.User != nil {
		errs.add(path, "must not contain credentials; use the token field")
	}
	// ParseQuery instead of u.Query, which drops malformed parameters.
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		errs.add(path, "has an invalid query string")
	}
	for name := range query {
		if isCredentialParam(name) {
			errs.add(path, "must not contain credentials in the query string; use the token field")
			break
		}
	}
}

// isCredentialParam reports whether a query parameter name looks like it
// carries a credential. Case, "-", "_" and "." are ignored, so access_token,
// X-Api-Key and accessToken all match. Keep in sync with
// docs/configuration.md.
func isCredentialParam(name string) bool {
	n := strings.NewReplacer("-", "", "_", "", ".", "").Replace(strings.ToLower(name))
	for _, suffix := range []string{"token", "apikey", "accesskey", "secretkey", "secret", "password"} {
		if strings.HasSuffix(n, suffix) {
			return true
		}
	}
	switch n {
	case "auth", "authorization", "bearer", "credential", "credentials", "jwt", "passwd", "pwd", "sig", "signature":
		return true
	}
	return false
}

// hasCredentials reports whether a URL-like string carries user info such
// as https://user:token@host. The bare user "git" in an ssh URL
// (git+ssh://git@host/...) is the usual login name, not a credential.
func hasCredentials(s string) bool {
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok || scheme == "" {
		return false
	}
	host, _, _ := strings.Cut(rest, "/")
	at := strings.LastIndex(host, "@")
	if at < 0 {
		return false
	}
	scheme = strings.ToLower(scheme)
	isSSH := scheme == "ssh" || scheme == "git+ssh"
	return !isSSH || host[:at] != "git"
}

func validateDetectors(d *Detectors, errs *errorList) {
	if !d.Secrets.Required {
		errs.add([]string{"detectors", "secrets", "required"}, "built-in detectors cannot be optional")
	}
	if !d.Injection.Required {
		errs.add([]string{"detectors", "injection", "required"}, "built-in detectors cannot be optional")
	}
	if t := d.Injection.Threshold; t < 0 || t > 1 {
		errs.add([]string{"detectors", "injection", "threshold"}, "must be from 0 to 1")
	}
	for _, a := range []struct {
		name   string
		action Action
	}{{"secrets", d.Secrets.Action}, {"pii", d.PII.Action}, {"injection", d.Injection.Action}} {
		switch a.action {
		case ActionAllow, ActionRedact, ActionDeny:
		default:
			errs.add([]string{"detectors", a.name, "action"}, `must be "allow", "redact" or "deny"`)
		}
	}
}

// validateFailOpen applies ADR-003: when enabled, a reason and an expiry at
// most MaxFailOpenWindow after startup are required.
func validateFailOpen(f FailOpen, now time.Time, errs *errorList) {
	if !f.Enabled {
		return
	}
	if strings.TrimSpace(f.Reason) == "" {
		errs.add([]string{"fail_open", "reason"}, "required when fail_open is enabled")
	}
	path := []string{"fail_open", "until"}
	switch {
	case f.Until.IsZero():
		errs.add(path, "required when fail_open is enabled")
	case !f.Until.After(now):
		errs.add(path, "is in the past; fail_open has expired")
	case f.Until.Sub(now) > MaxFailOpenWindow:
		errs.add(path, "must be at most 7 days after startup")
	}
}
