// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"maps"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// secretFields lists the secret fields as path patterns; "*" matches any
// array index or map key. Keep in sync with expandSecrets, doc.go, the schema
// ($defs/secretRef) and docs/configuration.md.
var secretFields = [][]string{
	{"upstreams", "*", "token"},
	{"upstreams", "*", "env", "*"},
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

// checkStrings rejects ${...} outside secret fields, so a secret cannot be
// pulled into a field that is logged or echoed, and agent keys everywhere,
// because the file holds only their hashes. Keys of mappings are checked too.
func checkStrings(v any, path []string, errs *errorList) {
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			p := append(append([]string(nil), path...), k)
			if strings.Contains(k, "${") {
				errs.add(path, "environment references (${...}) are not allowed in keys")
			}
			if holdsAgentKey(k) {
				errs.add(path, inlineAgentKey)
			}
			checkStrings(child, p, errs)
		}
	case []any:
		for i, child := range v {
			checkStrings(child, append(append([]string(nil), path...), strconv.Itoa(i)), errs)
		}
	case string:
		if strings.Contains(v, "${") && !isSecretField(path) {
			errs.add(path, "environment references (${...}) are allowed only in secret fields (upstreams[].token, upstreams[].env, approvals.webhook_url, approvals.signing_secret)")
		}
		if holdsAgentKey(v) {
			errs.add(path, inlineAgentKey)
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
	validateAgents(c.Agents, errs)
	validateAccess(c, errs)
	if c.Policy != nil {
		validateBundle(c.Policy.Bundle, errs)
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
	validateAudit(&c.Audit, errs)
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
	if strings.Contains(host, "/") {
		errs.add(path, `host must not contain "/"`)
	}
	// ParseUint, unlike Atoi, rejects a sign.
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n < 1 {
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
			if u.Env != nil {
				errs.add(at("env"), "not allowed when transport is http")
			}
			if u.Cwd != "" {
				errs.add(at("cwd"), "not allowed when transport is http")
			}
		case TransportStdio:
			if len(u.Command) == 0 {
				errs.add(at("command"), "required when transport is stdio")
			}
			if u.URL != "" {
				errs.add(at("url"), "not allowed when transport is stdio; use command")
			}
			if u.Token.IsSet() {
				errs.add(at("token"), "not allowed when transport is stdio; use env")
			}
			validateEnv(u.Env, at("env"), errs)
			if u.Cwd != "" && (!isAbsolute(u.Cwd) || strings.ContainsFunc(u.Cwd, unicode.IsControl)) {
				errs.add(at("cwd"), "must be an absolute path without control characters")
			}
		default:
			errs.add(at("transport"), `must be "http" or "stdio"`)
		}
	}
}

// validateEnv checks the variables for an MCP server. The schema has checked
// the form of the names.
func validateEnv(env map[string]Secret, path []string, errs *errorList) {
	names := slices.Sorted(maps.Keys(env))
	for i, name := range names {
		if slices.ContainsFunc(names[:i], func(other string) bool { return strings.EqualFold(other, name) }) {
			// Windows would keep one of the two.
			errs.add(path, "two variables have names that differ only in case")
		}
		if env[name].Env() == AgentKeyVariable {
			errs.add(append(path, name), "must not pass the agent key ("+AgentKeyVariable+") to an MCP server")
		}
	}
}

// isAbsolute reports whether p is an absolute path on Unix or on Windows, so that
// a file can be checked on another system than the one it is for.
func isAbsolute(p string) bool {
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\\`) || isDrivePath(p)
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
	credentials, err := queryHasCredentials(u.RawQuery)
	if err != nil {
		errs.add(path, "has an invalid query string")
	}
	if credentials {
		errs.add(path, "must not contain credentials in the query string; use the token field")
	}
}

// validateBundle rejects credentials in policy.bundle, which can be a local
// path, a URL or the scp form of Git (git@host:path).
func validateBundle(bundle string, errs *errorList) {
	path := []string{"policy", "bundle"}
	if hasCredentials(bundle) {
		errs.add(path, "must not contain credentials; use a credential helper or a local path")
	}
	main, _, _ := strings.Cut(bundle, "#")
	_, query, _ := strings.Cut(main, "?")
	credentials, err := queryHasCredentials(query)
	if err != nil && strings.Contains(bundle, "://") {
		errs.add(path, "has an invalid query string")
	}
	if credentials {
		errs.add(path, "must not contain credentials in the query string; use a credential helper or a local path")
	}
}

// queryHasCredentials reports whether a parameter of a raw query string has
// a credential-like name, and whether the query is malformed. It checks the
// well-formed parameters of a malformed query too.
func queryHasCredentials(raw string) (bool, error) {
	// ParseQuery instead of URL.Query, which drops malformed parameters.
	query, err := url.ParseQuery(raw)
	for name := range query {
		if isCredentialParam(name) {
			return true, err
		}
	}
	return false, err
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

// hasCredentials reports whether a bundle location carries user info, such
// as https://user:password@host or user:password@host:path. A user without a
// password counts, because it is often a token. The exception is the bare
// user git over ssh (ssh://git@host/..., git+ssh://git@host/... and
// git@host:path): the usual login name, not a credential.
func hasCredentials(s string) bool {
	if rest, ok := strings.CutPrefix(s, "//"); ok {
		return urlHasCredentials("", rest)
	}
	// An @ before "://" means that "://" is part of a password.
	scheme, rest, ok := strings.Cut(s, "://")
	if ok && scheme != "" && !strings.Contains(scheme, "@") {
		return urlHasCredentials(strings.ToLower(scheme), rest)
	}
	return scpHasCredentials(s)
}

// urlHasCredentials checks the part of a URL after "//".
func urlHasCredentials(scheme, rest string) bool {
	authority := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority = rest[:i]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		isSSH := scheme == "ssh" || scheme == "git+ssh"
		return !isSSH || authority[:at] != "git"
	}
	if !strings.Contains(rest, "@") {
		return false
	}
	// The @ comes later. In https://host:8443/path@v1 it belongs to the
	// path, but in https://user:pass/word@host the password has a slash,
	// and what looks like the port is not a number.
	if strings.HasPrefix(authority, "[") { // IPv6 address
		_, authority, _ = strings.Cut(authority, "]")
	}
	_, port, hasPort := strings.Cut(authority, ":")
	if !hasPort {
		return false
	}
	_, err := strconv.ParseUint(port, 10, 16)
	return err != nil
}

// scpHasCredentials checks a location without a scheme: the scp form
// [user@]host:path or a local path. Like Git, it takes a location with a
// slash before the first colon for a path.
func scpHasCredentials(s string) bool {
	at := strings.LastIndex(s, "@")
	colon := strings.Index(s, ":")
	if at < 0 || colon < 0 || strings.ContainsAny(s[:colon], `/\`) {
		return false
	}
	if isDrivePath(s) {
		return false
	}
	rest, isGit := strings.CutPrefix(s, "git@")
	if !isGit {
		return true
	}
	// git@host:path, where the path may have an @ (git@host:path@v1). An @
	// in the host, or a colon after a later @, means another user.
	host, _, _ := strings.Cut(rest, ":")
	return strings.Contains(host, "@") || at > len("git") && strings.Contains(s[at:], ":")
}

// isDrivePath reports whether s is a Windows path such as C:\dir. A path
// has no second colon.
func isDrivePath(s string) bool {
	return len(s) > 2 && s[1] == ':' && (s[2] == '\\' || s[2] == '/') && !strings.Contains(s[2:], ":")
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
	if t := d.Injection.Timeout(); t < MinInjectionTimeout || t > MaxInjectionTimeout {
		errs.add([]string{"detectors", "injection", "timeout_ms"}, fmt.Sprintf("must be from %d to %d", MinInjectionTimeout.Milliseconds(), MaxInjectionTimeout.Milliseconds()))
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

// validateAudit checks that calls can be recorded: without a primary sink the
// pipeline refuses to start (ADR-004).
func validateAudit(a *Audit, errs *errorList) {
	hasFile := slices.Contains(a.Sinks, AuditSinkFile)
	if !hasFile && !slices.Contains(a.Sinks, AuditSinkStdout) {
		errs.add([]string{"audit", "sinks"}, `must include a primary audit sink, "stdout" or "file"; the other sinks only export events`)
	}
	switch {
	case hasFile && a.File == nil:
		errs.add([]string{"audit", "file"}, `required when audit.sinks includes "file"`)
	case !hasFile && a.File != nil:
		errs.add([]string{"audit", "file"}, `not allowed when audit.sinks does not include "file"`)
	case a.File == nil:
	case (a.File.Path == "") == (a.File.Dir == ""):
		errs.add([]string{"audit", "file"}, "must have exactly one of path and dir")
	case isBlankPath(a.File.Path):
		errs.add([]string{"audit", "file", "path"}, "must not be blank or have control characters")
	case isBlankPath(a.File.Dir):
		errs.add([]string{"audit", "file", "dir"}, "must not be blank or have control characters")
	}
	if a.LogPayloads {
		errs.add([]string{"audit", "log_payloads"}, "is not supported yet: payloads are never written to the audit log; remove it or set it to false")
	}
}

// isBlankPath reports whether p is set but blank, or has control characters.
func isBlankPath(p string) bool {
	return p != "" && (strings.TrimSpace(p) == "" || strings.ContainsFunc(p, unicode.IsControl))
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
