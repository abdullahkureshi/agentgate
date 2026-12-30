// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"log/slog"
	"path/filepath"

	"github.com/abdullahkureshi/agentgate/internal/config"
)

// missing returns the settings that this version cannot honour on stdio. A gateway
// that ignored them would protect less than its configuration says. An optional
// detector is only a warning, because the operator accepted to run without it.
func missing(cfg *config.Config, upstream int, log *slog.Logger) []config.FieldError {
	var out []config.FieldError
	refuse := func(path, reason string) { out = append(out, config.FieldError{Path: path, Reason: reason}) }

	d := cfg.Detectors
	for _, s := range []struct {
		name                     string
		built, enabled, required bool
	}{
		{"secrets", built.secrets, d.Secrets.Enabled, d.Secrets.Required},
		{"pii", built.pii, d.PII.Enabled, d.PII.Required},
		{"injection", built.injection, d.Injection.Enabled, d.Injection.Required},
		{"ml", built.ml, d.ML.Enabled, d.ML.Required},
	} {
		switch {
		case s.built || !s.enabled:
		case s.required:
			refuse("detectors."+s.name+".enabled", fmt.Sprintf(
				"this version has no %s detector, so nothing would be checked; set it to false to run without this protection", s.name))
		default:
			log.Warn("this version does not have an optional detector that is switched on: nothing is checked by it", "detector", s.name)
		}
	}

	const remove = "; remove it to run without it"
	if cfg.Policy != nil {
		refuse("policy", "this version has no policy engine"+remove)
	}
	if cfg.Limits.Default != nil {
		refuse("limits.default", "this version has no rate limits and budgets"+remove)
	}
	if len(cfg.Limits.PerAgent) > 0 {
		refuse("limits.per_agent", "this version has no rate limits and budgets"+remove)
	}
	if len(cfg.Limits.PerTool) > 0 {
		refuse("limits.per_tool", "this version has no rate limits and budgets"+remove)
	}
	if cfg.Approvals != nil {
		refuse("approvals", "this version has no approvals"+remove)
	}
	if cfg.Upstreams[upstream].PinFile != "" {
		refuse(field(upstream, "pin_file"), "this version does not check pinned tool definitions"+remove)
	}

	for i, sink := range cfg.Audit.Sinks {
		path := fmt.Sprintf("audit.sinks[%d]", i)
		switch sink {
		case config.AuditSinkFile:
		case config.AuditSinkStdout:
			refuse(path, "standard output carries MCP messages; use the file sink (sinks: [file])")
		default:
			refuse(path, fmt.Sprintf("this version has no %s sink, so events would not arrive", sink))
		}
	}
	if f := cfg.Audit.File; f != nil {
		const why = "must be an absolute path, because the client chooses the current directory"
		if f.Path != "" && !filepath.IsAbs(f.Path) {
			refuse("audit.file.path", why)
		}
		if f.Dir != "" && !filepath.IsAbs(f.Dir) {
			refuse("audit.file.dir", why)
		}
	}
	return out
}

// field returns the path of a setting of an upstream.
func field(upstream int, name string) string { return fmt.Sprintf("upstreams[%d].%s", upstream, name) }
