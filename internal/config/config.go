// SPDX-License-Identifier: Apache-2.0

package config

import "time"

// Mode is the enforcement mode.
type Mode string

// Enforcement modes.
const (
	// ModeEnforce applies every decision. It is the default.
	ModeEnforce Mode = "enforce"
	// ModeShadow evaluates and logs decisions as would_deny but blocks
	// nothing in stages 2 to 6 (FR-15, ADR-004).
	ModeShadow Mode = "shadow"
)

// Transport is how the gateway reaches an upstream MCP server.
type Transport string

// Upstream transports.
const (
	TransportHTTP  Transport = "http"
	TransportStdio Transport = "stdio"
)

// Action is what a detector does with a finding.
type Action string

// Detector actions.
const (
	ActionAllow  Action = "allow" // record the finding, change nothing
	ActionRedact Action = "redact"
	ActionDeny   Action = "deny"
)

// Primary audit sinks. At least one is required; every other sink only exports
// events (ADR-003).
const (
	AuditSinkStdout = "stdout"
	AuditSinkFile   = "file"
)

// Defaults applied by Load.
const (
	DefaultListen               = "127.0.0.1:8443"
	DefaultMode                 = ModeEnforce
	DefaultAccess               = ActionDeny
	DefaultRequestTimeout       = 60 * time.Second
	DefaultPolicyReload         = 30 * time.Second
	DefaultPolicyQuery          = "data.agentgate.tools.decision"
	DefaultInjectionThreshold   = 0.8
	DefaultInjectionTimeout     = 2 * time.Second
	MinInjectionTimeout         = 100 * time.Millisecond
	MaxInjectionTimeout         = 10 * time.Second
	DefaultMLTimeout            = 40 * time.Millisecond
	DefaultApprovalTimeout      = 300 * time.Second
	DefaultOnTimeout            = "deny"
	DefaultAuditSink            = AuditSinkStdout
	DefaultMaxRequestBytes      = 1 << 20 // 1 MiB
	DefaultMaxResponseBytes     = 4 << 20 // 4 MiB; images arrive as base64
	DefaultMaxConcurrentCalls   = 32
	MaxFailOpenWindow           = 7 * 24 * time.Hour
	approvalRequestTimeoutSlack = 60 // seconds added to the approval timeout
)

// AgentKeyVariable is the environment variable in which a client on stdio passes
// its agent key. No upstream may get it.
const AgentKeyVariable = "AGENTGATE_KEY"

// DefaultPIIEntities are the PII entities scanned when none are listed.
var DefaultPIIEntities = []string{"EMAIL", "IBAN", "PHONE"}

// Config is the parsed and validated gateway.yaml. Load returns it with
// defaults applied and secrets expanded.
type Config struct {
	// Listen is the agent-facing listener address, host:port.
	Listen string `json:"listen"`
	// Mode is enforce (default) or shadow.
	Mode Mode `json:"mode"`
	// RequestTimeoutSeconds bounds one request, from when the gateway has read
	// it to the answer. It is longer than Approvals.TimeoutSeconds when approvals
	// are configured.
	RequestTimeoutSeconds int `json:"request_timeout_seconds"`
	// Upstreams are the MCP servers behind the gateway (at least one).
	Upstreams []Upstream `json:"upstreams"`
	// Agents may use the gateway. Without agents, every call is denied.
	Agents []Agent `json:"agents,omitempty"`
	// Access says which agent may call which tool (FR-02).
	Access Access `json:"access"`
	// Policy is nil when no policy bundle is configured.
	Policy *Policy `json:"policy,omitempty"`
	// Detectors configures the content scanners.
	Detectors Detectors `json:"detectors"`
	// Limits configures rate limits and budgets (FR-07).
	Limits Limits `json:"limits"`
	// Approvals is nil when no approval channel is configured; calls that
	// policy marks require_approval are then denied (ADR-004).
	Approvals *Approvals `json:"approvals,omitempty"`
	// Audit configures the audit log.
	Audit Audit `json:"audit"`
	// FailOpen is the time-boxed emergency switch from ADR-003.
	FailOpen FailOpen `json:"fail_open"`
}

// RequestTimeout returns RequestTimeoutSeconds as a duration.
func (c *Config) RequestTimeout() time.Duration {
	return time.Duration(c.RequestTimeoutSeconds) * time.Second
}

// Upstream is one MCP server behind the gateway.
type Upstream struct {
	// Name identifies the upstream in policy input and audit events. Unique.
	Name      string    `json:"name"`
	Transport Transport `json:"transport"`
	// URL is the MCP endpoint (transport http only).
	URL string `json:"url,omitempty"`
	// Command is the program and its arguments (transport stdio only).
	Command []string `json:"command,omitempty"`
	// Env holds variables for the MCP server by name (transport stdio only). The
	// server gets no other variable of the gateway except a short fixed list.
	Env map[string]Secret `json:"env,omitempty"`
	// Cwd is the working directory of the MCP server, an absolute path (transport
	// stdio only). Empty means the directory of the configuration file.
	Cwd string `json:"cwd,omitempty"`
	// PinFile is the tool-definition pin file (FR-09), optional.
	PinFile string `json:"pin_file,omitempty"`
	// Token is a bearer token for the upstream (transport http only).
	Token Secret `json:"token"`
}

// Policy configures the OPA policy bundle (FR-08).
type Policy struct {
	// Bundle is a local path or git+https URL.
	Bundle        string `json:"bundle"`
	ReloadSeconds int    `json:"reload_seconds"`
	// Query is the Rego decision to evaluate.
	Query string `json:"query"`
}

// ReloadInterval returns ReloadSeconds as a duration.
func (p *Policy) ReloadInterval() time.Duration {
	return time.Duration(p.ReloadSeconds) * time.Second
}

// Detectors configures the content scanners. Required detectors deny the
// call when they are unavailable; optional ones are skipped and logged
// (ADR-003). Every detector is required by default, and the built-in ones
// (secrets, injection) always are. Enabled false removes the protection.
type Detectors struct {
	Secrets   SecretsDetector   `json:"secrets"`
	PII       PIIDetector       `json:"pii"`
	Injection InjectionDetector `json:"injection"`
	ML        MLDetector        `json:"ml"`
}

// SecretsDetector configures secret detection (FR-05).
type SecretsDetector struct {
	Enabled  bool   `json:"enabled"`
	Required bool   `json:"required"`
	Action   Action `json:"action"`
}

// PIIDetector configures PII detection (FR-11).
type PIIDetector struct {
	Enabled  bool     `json:"enabled"`
	Required bool     `json:"required"`
	Entities []string `json:"entities"`
	Action   Action   `json:"action"`
}

// InjectionDetector configures rule-based prompt-injection detection (FR-06).
type InjectionDetector struct {
	Enabled  bool `json:"enabled"`
	Required bool `json:"required"`
	// Threshold is the score from 0 to 1 at which Action applies.
	Threshold float64 `json:"threshold"`
	Action    Action  `json:"action"`
	// TimeoutMS is the limit for all scans of one call together. A call that needs
	// longer is denied.
	TimeoutMS int `json:"timeout_ms"`
}

// Timeout returns TimeoutMS as a duration.
func (i InjectionDetector) Timeout() time.Duration {
	return time.Duration(i.TimeoutMS) * time.Millisecond
}

// MLDetector configures the optional ML classifier sidecar (FR-12).
type MLDetector struct {
	Enabled   bool `json:"enabled"`
	Required  bool `json:"required"`
	TimeoutMS int  `json:"timeout_ms"`
}

// Timeout returns TimeoutMS as a duration.
func (m MLDetector) Timeout() time.Duration {
	return time.Duration(m.TimeoutMS) * time.Millisecond
}

// Limits configures the size and number of messages, and rate limits and budget
// caps (FR-07). A nil Limit means no limit at that level.
type Limits struct {
	// MaxRequestBytes is the largest message from a client.
	MaxRequestBytes int `json:"max_request_bytes"`
	// MaxResponseBytes is the largest message from an MCP server.
	MaxResponseBytes int `json:"max_response_bytes"`
	// MaxConcurrentCalls is how many requests may run at once in one gateway
	// process.
	MaxConcurrentCalls int `json:"max_concurrent_calls"`

	Default  *Limit           `json:"default,omitempty"`
	PerAgent map[string]Limit `json:"per_agent,omitempty"`
	PerTool  map[string]Limit `json:"per_tool,omitempty"`
}

// Limit is one rate limit and budget. A zero field means not limited; Load
// returns it only for a field that is not in the file, and rejects a written
// zero.
type Limit struct {
	CallsPerMinute int     `json:"calls_per_minute,omitempty"`
	DailyBudgetEUR float64 `json:"daily_budget_eur,omitempty"`
}

// Approvals configures human-in-the-loop approvals (FR-10).
type Approvals struct {
	// Channel is slack or webhook.
	Channel        string `json:"channel"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	// OnTimeout is always deny.
	OnTimeout     string `json:"on_timeout"`
	WebhookURL    Secret `json:"webhook_url"`
	SigningSecret Secret `json:"signing_secret"`
}

// Timeout returns TimeoutSeconds as a duration.
func (a *Approvals) Timeout() time.Duration {
	return time.Duration(a.TimeoutSeconds) * time.Second
}

// Audit configures the audit log (FR-04).
type Audit struct {
	// Sinks always includes a primary audit sink, stdout or file.
	Sinks []string `json:"sinks"`
	// File is set exactly when Sinks includes file.
	File *AuditFile `json:"file,omitempty"`
	// LogPayloads is always false: payloads are never written to the audit log.
	LogPayloads bool `json:"log_payloads"`
}

// AuditFile configures the file sink. Exactly one of Path and Dir is set.
type AuditFile struct {
	// Path is the file that events are appended to.
	Path string `json:"path,omitempty"`
	// Dir is the directory in which every gateway process creates a file of its
	// own.
	Dir string `json:"dir,omitempty"`
}

// FailOpen is the emergency switch from ADR-003. It is active only while
// Enabled is true and the current time is before Until.
type FailOpen struct {
	Enabled bool      `json:"enabled"`
	Reason  string    `json:"reason,omitempty"`
	Until   time.Time `json:"until,omitzero"`
}

// Active reports whether fail-open applies at time now.
func (f FailOpen) Active(now time.Time) bool {
	return f.Enabled && now.Before(f.Until)
}

// defaults returns a Config holding every default that applies before the
// file is decoded on top of it. Defaults inside optional blocks (policy,
// approvals) and derived defaults are applied by applyDefaults.
func defaults() Config {
	return Config{
		Listen: DefaultListen,
		Mode:   DefaultMode,
		Access: Access{Default: DefaultAccess},
		Detectors: Detectors{
			Secrets:   SecretsDetector{Enabled: true, Required: true, Action: ActionRedact},
			PII:       PIIDetector{Enabled: false, Required: true, Action: ActionRedact},
			Injection: InjectionDetector{Enabled: true, Required: true, Threshold: DefaultInjectionThreshold, Action: ActionDeny, TimeoutMS: int(DefaultInjectionTimeout / time.Millisecond)},
			ML:        MLDetector{Enabled: false, Required: true, TimeoutMS: int(DefaultMLTimeout / time.Millisecond)},
		},
		Limits: Limits{
			MaxRequestBytes:    DefaultMaxRequestBytes,
			MaxResponseBytes:   DefaultMaxResponseBytes,
			MaxConcurrentCalls: DefaultMaxConcurrentCalls,
		},
		Audit: Audit{Sinks: []string{DefaultAuditSink}},
	}
}

// applyDefaults fills defaults that depend on optional blocks or on other
// fields.
func applyDefaults(c *Config) {
	if c.Policy != nil {
		if c.Policy.ReloadSeconds == 0 {
			c.Policy.ReloadSeconds = int(DefaultPolicyReload / time.Second)
		}
		if c.Policy.Query == "" {
			c.Policy.Query = DefaultPolicyQuery
		}
	}
	if len(c.Detectors.PII.Entities) == 0 {
		c.Detectors.PII.Entities = append([]string(nil), DefaultPIIEntities...)
	}
	if c.Approvals != nil {
		if c.Approvals.TimeoutSeconds == 0 {
			c.Approvals.TimeoutSeconds = int(DefaultApprovalTimeout / time.Second)
		}
		if c.Approvals.OnTimeout == "" {
			c.Approvals.OnTimeout = DefaultOnTimeout
		}
	}
	if c.RequestTimeoutSeconds == 0 {
		c.RequestTimeoutSeconds = int(DefaultRequestTimeout / time.Second)
		if c.Approvals != nil {
			c.RequestTimeoutSeconds = c.Approvals.TimeoutSeconds + approvalRequestTimeoutSlack
		}
	}
}
