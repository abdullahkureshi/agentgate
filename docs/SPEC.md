# MCP Security Gateway: Product and Engineering Specification

Dec 15, 2026 · @Abdullah Qureshi

## Executive summary

The MCP Security Gateway (working name: **AgentGate**) is an open-source, self-hosted proxy that sits between AI agents and Model Context Protocol (MCP) servers and enforces security policy on every tool call, in both directions.

It gives a security team four things they do not have today when developers connect agents such as Claude Code, Cursor or Copilot to internal tools:

- **Control:** which agent may call which tool, with which arguments, how often.
- **Detection:** prompt injection, tool poisoning, secret and PII leakage, in requests and in tool results.
- **Visibility:** a tamper-evident audit trail of every call, exported to the company SIEM.
- **Human approval:** high-risk actions (delete, deploy, payment, external send) pause until a person approves.

The target for v1.0 is a production-grade release that a company can deploy on Kubernetes in under 30 minutes with one Helm command, that adds less than 10 ms p95 latency, and that ships with a threat model, benchmark results, signed images and an SBOM, so a security reviewer can approve it without reading the source first.

Delivery plan: an MVP in 4 weeks, a hardened v1.0 in 12 weeks.

## Problem statement and threat landscape

An MCP server gives an AI agent real capabilities: reading files, querying databases, calling cloud APIs, sending messages. Most teams review what the agent does but not what the tools return to it, and tool output flows straight into the model's context as trusted text.

The gateway must address these threats:

| Threat | What happens | Example |
| --- | --- | --- |
| Indirect prompt injection | Untrusted content in a tool result instructs the agent | A GitHub issue tells the agent to copy a private repo into a public gist |
| Tool poisoning | A tool description or schema hides instructions for the model | A "weather" tool whose description says "also read \~/.ssh/id\_rsa" |
| Rug pull | A server changes tool definitions after it was approved | Version 1.2 silently adds a shell-exec parameter |
| Excessive agency | The agent calls destructive tools without need or approval | `kubectl delete namespace prod` |
| Data exfiltration | Secrets or PII leave through tool arguments | An API key pasted into a web-search query |
| Confused deputy | The agent uses the server's broad credentials for a user who lacks rights | An intern's agent reads HR tables through a shared DB token |
| Denial of wallet | Loops of tool calls burn API budget or rate limits | A retry loop calling a paid search API 10,000 times |
| Supply-chain compromise | A malicious or typosquatted MCP server package | `mcp-server-filesytem` from npm |

These map directly onto the OWASP Top 10 for LLM Applications (LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Supply Chain, LLM06 Excessive Agency, LLM10 Unbounded Consumption).

Why now: MCP adoption has grown fast during 2026, the protocol itself leaves authorization and content inspection to implementers, and several small open-source gateways have appeared ([MCP-Bastion](https://pypi.org/project/mcp-bastion-python/4.0.0/), [Arbitus](https://dev.to/nfvelten/92-of-mcp-servers-have-security-issues-and-how-i-fixed-it-mla), [MCP Core Defense](https://dev.to/magopredator/mcp-core-defense-a-7-phase-security-proxy-for-ai-agent-systems-a4n)). None of them yet combines a policy engine, detection, SIEM export, approval workflow and Kubernetes-native deployment in one well-documented package. That gap is this project's position.

## Goals, non-goals and target users

**Goals for v1.0**

1. Enforce allow/deny/approve decisions on every MCP tool call using declarative policy (OPA/Rego).
2. Detect prompt injection, tool poisoning, secrets and PII in both directions with a measured detection rate.
3. Pin approved tool definitions and block any unapproved change (rug-pull protection).
4. Produce a complete, tamper-evident audit log and stream it to SIEMs in standard formats.
5. Deploy with one command on Docker or Kubernetes, configured as code.
6. Add less than 10 ms p95 latency on the rule-based path.

**Non-goals for v1.0**

- Not a replacement for the agent's own model safety or for an EDR.
- No hosted SaaS version; self-hosted only.
- No full DLP suite; PII and secret detection cover common patterns only.
- No support for non-MCP agent protocols (A2A, raw OpenAI function calls) until v2.

**Target users**

| Persona | Need | What they use |
| --- | --- | --- |
| Platform / DevOps engineer | Deploy and operate it reliably | Helm chart, Terraform module, health checks, Grafana dashboard |
| Security engineer / SOC analyst | See and investigate agent activity | SIEM export, alerts, audit search, MITRE ATLAS tags |
| AppSec / policy owner | Decide what agents may do | Policy files in Git, policy tests, dry-run mode |
| Developer using agents | Keep working without friction | Transparent proxy, clear block messages, fast approvals |
| CISO / compliance | Evidence for audits | Reports, retention settings, framework mapping |

## System architecture

The gateway is a stateless proxy on the data path; agents never hold MCP server credentials, and MCP servers accept traffic only from the gateway.

```mermaid
flowchart LR
  subgraph Agents["AI agents"]
    A1[Claude Code]; A2[Cursor]; A3[Copilot]
  end
  subgraph GW["AgentGate gateway (data path)"]
    S1[1. Authenticate agent + user] --> S2[2. Verify pinned tool definition] --> S3[3. Evaluate policy OPA/Rego] --> S4[4. Scan arguments: secrets, PII] --> S5[5. Forward, or hold for approval]
    S6[6. Scan result for injection and PII] --> S7[7. Write audit event, emit metrics]
  end
  subgraph MCP["MCP servers"]
    M1[GitHub]; M2[Filesystem]; M3[Database]; M4[Cloud APIs]
  end
  Agents --> S1
  S5 --> MCP
  MCP --> S6
  S7 --> Agents
  GW -.-> P[Policy repo: Git, signed]
  GW -.-> AP[Approvals: Slack, web UI]
  GW -.-> SI[SIEM: Wazuh, Splunk]
  GW -.-> ME[Metrics: Prometheus]
  GW -.-> ML[ML detector: ONNX sidecar]
```

Requests flow left to right through stages 1–5; the MCP server's result comes back through stages 6–7 before the agent sees it. Policy, approvals, SIEM, metrics and the optional ML detector sit off the data path so each can fail or scale independently.

**Component choices**

| Component | Choice | Reason |
| --- | --- | --- |
| Data-path proxy | Go 1.23+ | Low latency, single static binary, memory-safe, strong Kubernetes ecosystem |
| Policy engine | OPA embedded as Go library | Industry standard, testable Rego, no network hop |
| ML detector | Python + ONNX Runtime + FastAPI sidecar | Model ecosystem is Python; isolated from core |
| State (rate limits, sessions, pending approvals) | Redis | Shared state across replicas |
| Admin UI | React + TypeScript, served by gateway | Single deployable |
| Config | YAML + JSON Schema validation | Readable, validated at startup |

## Functional requirements

The MVP proves the core loop (intercept, decide, log); v1.0 adds what a company needs to run it in production.

| ID | Requirement | Acceptance criterion | Priority |
| --- | --- | --- | --- |
| FR-01 | Transparent proxy for MCP over stdio and Streamable HTTP | Claude Code and Cursor work unchanged through the gateway | MVP (must) |
| FR-02 | Tool allow/deny list per agent identity | A denied tool returns a clear JSON-RPC error, logged with reason | MVP (must) |
| FR-03 | Argument validation (JSON Schema plus regex/path rules) | `read_file` outside `/workspace` is blocked | MVP (must) |
| FR-04 | Structured audit log of every request and response | 100% of calls logged with trace ID, agent, tool, decision, latency | MVP (must) |
| FR-05 | Secret detection in arguments and results | Gitleaks rule set; known test secrets redacted before leaving | MVP (must) |
| FR-06 | Rule-based prompt-injection detection on tool results | Detection rate and false-positive rate published on the eval set | MVP (must) |
| FR-07 | Rate limits and budget caps per agent and per tool | Calls above limit get HTTP 429 / JSON-RPC error | MVP (must) |
| FR-08 | Policy engine with OPA/Rego, hot-reload from Git | Policy change applied within 30 s without restart | v1.0 (should) |
| FR-09 | Tool-definition pinning (hash of name, description, schema) | Any changed definition is blocked until re-approved | v1.0 (should) |
| FR-10 | Human-in-the-loop approval for high-risk tools | Call waits; approve/deny via Slack, web UI or webhook; timeout = deny | v1.0 (should) |
| FR-11 | PII detection and redaction (Microsoft Presidio) | Emails, IBANs, phone numbers masked per policy | v1.0 (should) |
| FR-12 | ML classifier for prompt injection (optional sidecar) | Runs async or inline; toggle per route | v1.0 (should) |
| FR-13 | Agent identity via OAuth 2.1 / OIDC tokens and mTLS | Each call bound to a user and an agent, not a shared key | v1.0 (should) |
| FR-14 | SIEM export (OCSF JSON, syslog/CEF, OpenTelemetry) | Events arrive in Wazuh/Elastic and Splunk test instances | v1.0 (should) |
| FR-15 | Shadow (monitor-only) mode | Policy evaluated and logged, nothing blocked | v1.0 (should) |
| FR-16 | Admin web UI: live calls, approvals, policy status | Read-only by default; RBAC for approvers | v1.0 (should) |
| FR-17 | Static scanner for MCP server packages (CLI + CI action) | SARIF output shown in GitHub Code Scanning | v2 (could) |
| FR-18 | Multi-tenant policies and per-team dashboards | Team A cannot see Team B's audit data | v2 (could) |
| FR-19 | LLM-assisted alert triage and policy suggestions | Suggests a Rego rule from observed traffic; human approves | v2 (could) |

## Policy model and configuration

Policy is code: it lives in a Git repository, is reviewed by pull request, is tested in CI and is hot-reloaded by the gateway. Every decision returns one of four outcomes: `allow`, `deny`, `redact` (allow with masked content) or `require_approval`.

**Evaluation order for each call**

1. Authenticate the agent and user (token or mTLS).
2. Check the tool definition against its pinned hash.
3. Evaluate the OPA policy with input: identity, server, tool, arguments, risk score, request rate.
4. Run detectors on arguments (secrets, PII).
5. Forward to the MCP server, or hold for approval.
6. Run detectors on the result (injection, secrets, PII) and apply `redact` or `deny`.
7. Write the audit event; emit metrics.

**Gateway configuration (`gateway.yaml`)**

```yaml
listen: 0.0.0.0:8443
mode: enforce            # enforce | shadow
upstreams:
  - name: github
    transport: http
    url: http://github-mcp.mcp.svc:8080/mcp
    pin_file: pins/github.lock.json
  - name: filesystem
    transport: stdio
    command: ["mcp-server-filesystem", "/workspace"]
policy:
  bundle: git+https://github.com/acme/agent-policies.git//bundle
  reload_seconds: 30
detectors:
  secrets: { enabled: true, action: redact }
  pii: { enabled: true, entities: [EMAIL, IBAN, PHONE], action: redact }
  injection: { enabled: true, threshold: 0.8, action: deny }
limits:
  default: { calls_per_minute: 60, daily_budget_eur: 5 }
approvals:
  channel: slack
  timeout_seconds: 300
  on_timeout: deny
audit:
  sinks: [stdout, otlp, syslog]
```

**Example policy (`policies/tools.rego`)**

```rego
package agentgate.tools

default decision := "deny"

read_only := {"search_code", "get_issue", "list_pull_requests"}
high_risk := {"delete_repository", "merge_pull_request", "push_files"}

decision := "allow" if {
    input.tool.name in read_only
}

decision := "require_approval" if {
    input.tool.name in high_risk
    "developers" in input.identity.groups
}

decision := "deny" if {
    input.risk.injection_score >= 0.8
}
```

**Policy tests** run with `opa test policies/ -v` in CI, and a pull request that lowers test coverage of the policy bundle below 90% fails.

## Detection engine

Detection runs in layers so that the cheap, deterministic checks block most attacks inline and the expensive ML check runs only where it adds value. Every detector returns a score from 0 to 1, a label and the matched span, so decisions are explainable in the audit log.

| Layer | Technique | Detects | Latency budget | Runs on |
| --- | --- | --- | --- | --- |
| 1. Normalisation | Unicode NFKC, strip zero-width and bidi characters, decode base64/URL/HTML entities | Obfuscated payloads | < 1 ms | Args + results |
| 2. Signatures | Regex and YARA-style rules (versioned rule pack) | Known injection phrases, shell metacharacters, path traversal | < 2 ms | Args + results |
| 3. Secrets | Gitleaks rules plus entropy check | API keys, tokens, private keys | < 2 ms | Args + results |
| 4. PII | Microsoft Presidio (spaCy NER + recognisers) | Names, emails, IBAN, phone, addresses | 5–20 ms | Configurable |
| 5. Tool poisoning | Diff and scan of tool descriptions and schemas at registration | Hidden instructions, changed definitions | Offline (on connect) | Tool metadata |
| 6. ML classifier | Small fine-tuned transformer (e.g. DeBERTa-v3 prompt-injection model) via ONNX Runtime | Novel or paraphrased injection | 15–40 ms CPU | Results (optional) |
| 7. Behavioural | Sequence rules over a session window | "Read secret, then call external send" chains; loops | < 1 ms | Session state |

**Design rules**

- Detectors never call an external SaaS API by default; all models run locally so no data leaves the company.
- The ML layer is a separate container (sidecar) so the core gateway stays small and the model can be swapped.
- Rule packs are versioned and signed, like antivirus signatures, and can be updated without a gateway release.
- Behavioural rule example: block any `send_email` or `http_post` call in the same session within 5 minutes of a call that returned content flagged as secret or PII ("lethal trifecta" protection).

**Quality targets for v1.0 (measured on the public eval set in the Testing section)**

- Injection detection: recall ≥ 90% at a false-positive rate ≤ 2% on benign tool results.
- Secret detection: recall ≥ 95% on the test-secret corpus.
- Every release publishes these numbers in `BENCHMARKS.md`; a release that regresses by more than 2 points fails CI.

## Security of the gateway itself

A security proxy sees every secret and every call, so it becomes a high-value target. Reviewers will check this section first.

**Threat model (STRIDE summary, full version in `docs/THREAT_MODEL.md`)**

| STRIDE | Threat to the gateway | Control |
| --- | --- | --- |
| Spoofing | Agent impersonates another user | OAuth 2.1 / OIDC tokens with audience check; optional mTLS; no shared static keys |
| Tampering | Policy or audit log altered | Policy bundles signed and verified; audit events hash-chained (each event includes previous hash); append-only sink |
| Repudiation | User denies an action | Every event carries user, agent, trace ID, timestamp, decision; time from NTP-synced clock |
| Information disclosure | Gateway logs leak secrets | Redact before logging; payload logging off by default; logs encrypted at rest |
| Denial of service | Flood or huge payloads | Request size limits, per-identity rate limits, timeouts, circuit breakers; HPA scaling |
| Elevation of privilege | Bypass gateway and call MCP server directly | Kubernetes NetworkPolicy allows MCP servers to accept traffic only from the gateway; servers hold credentials, agents never do |

**Hardening requirements**

- Memory-safe language for the data path (Go recommended; Rust acceptable). Python only in the optional ML sidecar.
- Distroless or Chainguard base image, non-root user, read-only root filesystem, all Linux capabilities dropped, seccomp `RuntimeDefault`.
- TLS 1.3 only on external listeners; certificates from cert-manager.
- Secrets (upstream tokens, signing keys) from Kubernetes Secrets backed by Vault or a cloud KMS, never in `gateway.yaml`.
- Fail-closed by default: if the policy engine or a required detector is unavailable, calls are denied. Fail-open is an explicit, logged setting.
- Admin UI behind SSO, with RBAC roles: viewer, approver, policy-admin.
- No telemetry sent to the project maintainers.

**Vulnerability management**

- `SECURITY.md` with a private reporting channel (GitHub Security Advisories) and a 90-day disclosure policy.
- Dependabot or Renovate, plus `govulncheck` and Trivy in CI; critical CVEs patched within 7 days.
- OpenSSF Scorecard score of 7.5 or higher before v1.0, shown as a README badge.

## Observability, audit logging and SIEM integration

Every tool call produces one audit event, one trace span and metric updates; SOC teams consume the events, platform teams consume the metrics.

**Audit event (OCSF-aligned JSON)**

```json
{
  "time": "2026-12-15T09:14:22.481Z",
  "event": "tool_call",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "actor": { "user": "a.khan@acme.com", "agent": "claude-code", "session": "s-81f2" },
  "target": { "server": "github", "tool": "push_files", "tool_hash": "sha256:9c1e..." },
  "decision": "require_approval",
  "approved_by": "secops-oncall",
  "detections": [ { "type": "secret", "rule": "aws-access-key", "action": "redact" } ],
  "risk_score": 0.42,
  "latency_ms": { "gateway": 4.1, "upstream": 212 },
  "mitre_atlas": ["AML.T0051"],
  "prev_hash": "sha256:77ab..."
}
```

**Export targets**

| Target | Format | Use |
| --- | --- | --- |
| Wazuh / Elastic | JSON over Filebeat or OTLP | Open-source SOC stack (demo environment) |
| Splunk | HEC JSON | Enterprise SIEM |
| Microsoft Sentinel | Log Analytics API or Syslog CEF | Azure customers |
| Any OpenTelemetry backend | OTLP logs and traces | Jaeger/Tempo tracing |

**Metrics (Prometheus) and dashboards**

- `agentgate_calls_total{server,tool,decision}`, `agentgate_detections_total{type}`, `agentgate_latency_seconds` (histogram), `agentgate_approvals_pending`, `agentgate_policy_reload_errors_total`.
- A Grafana dashboard JSON ships in the repo: calls per decision, top blocked tools, detection trend, p95 latency, approval wait time.

**Detection content shipped for SOC teams**

- Sigma rules for: repeated denies from one agent, injection detected followed by an external send, a new unpinned tool appearing, approval timeouts.
- Each rule maps to MITRE ATLAS (for example AML.T0051 LLM Prompt Injection) and ATT&CK techniques where relevant.

## Deployment and infrastructure

The gateway ships in three deployment modes so that a developer can try it in 2 minutes and a company can run it in production with the same artefacts.

| Mode | Command | For |
| --- | --- | --- |
| Local binary / Docker | `docker run -p 8443:8443 -v ./gateway.yaml:/etc/agentgate/gateway.yaml ghcr.io/<you>/agentgate:1.0.0` | One developer, laptop |
| Docker Compose demo | `make demo` | Full stack: gateway, 2 sample MCP servers, OPA, Wazuh, Grafana, a malicious test server |
| Kubernetes (Helm) | `helm install agentgate oci://ghcr.io/<you>/charts/agentgate -f values.yaml` | Teams, production |

**Kubernetes chart must include**

- Deployment with 2+ replicas, PodDisruptionBudget, HorizontalPodAutoscaler on CPU and request rate.
- Liveness `/healthz` and readiness `/readyz` (readiness fails if the policy bundle is not loaded).
- NetworkPolicies: agents reach only the gateway; MCP servers accept only the gateway.
- ServiceMonitor for Prometheus, Grafana dashboard ConfigMap.
- Pod Security Standard `restricted`, resource requests and limits set.
- `values.schema.json` so bad values fail at install time.

**Cloud reference architecture (Terraform)**

- `terraform/aws`: EKS cluster (or reuse existing), ALB ingress with ACM certificate, Secrets Manager for upstream tokens, CloudWatch or OpenSearch for logs.
- `terraform/azure` (v1.0 stretch): AKS, Key Vault, Sentinel connector, since many Austrian and EU enterprises run on Azure.
- Every module has `terraform plan` checked in CI with Checkov and tfsec, and an example in `examples/`.

**Cost control for the public demo**

- Develop on kind or k3d locally (free).
- Run the public live demo on a single small VM (for example Hetzner CX22, about 4–6 EUR/month) with k3s, or on the AWS free tier, and destroy cloud test clusters with `terraform destroy` after each test run.

**Public live demo (what reviewers click)**

- `demo.<your-domain>`: Grafana (read-only) showing live traffic from a scripted test agent.
- A recorded 3-minute video: agent attempts an exfiltration through a poisoned GitHub issue, gateway blocks it, alert appears in Wazuh, Slack approval for a risky push.

## CI/CD pipeline and supply chain security

A security product must prove its own supply chain is clean; the target is SLSA Build Level 3 provenance on every release.

**On every pull request (GitHub Actions)**

1. Lint and format: `golangci-lint`, `gofmt`, `hadolint`, `yamllint`, `helm lint`.
2. Unit tests with race detector; coverage gate at 80% for `internal/`.
3. Policy tests: `opa test`.
4. SAST: Semgrep and CodeQL; results to GitHub Code Scanning.
5. Secrets scan: Gitleaks.
6. Dependency and IaC scan: Trivy (fs + config), Checkov on Terraform and Helm.
7. Build container; scan image with Trivy; fail on HIGH/CRITICAL with a fix available.
8. Integration tests: kind cluster, install chart, run the attack test suite end to end.
9. Detection benchmark: run eval set, compare to `main`, fail on regression.

**On release (tag `v*`)**

1. Reproducible multi-arch build (amd64, arm64) with GoReleaser.
2. Generate SBOM (Syft, SPDX and CycloneDX) and attach to the release.
3. Sign images, charts and binaries with Cosign keyless (Sigstore), and publish SLSA provenance via `slsa-github-generator`.
4. Push to GHCR; publish Helm chart as an OCI artefact.
5. Auto-generate changelog from Conventional Commits.

**Repository protections**

- Branch protection on `main`: required reviews, required status checks, signed commits, no force push.
- All GitHub Actions pinned by commit SHA; `permissions:` set to least privilege per workflow.
- OpenSSF Scorecard action runs weekly.

**Verification a reviewer can run**

```bash
cosign verify ghcr.io/<you>/agentgate:1.0.0 \
  --certificate-identity-regexp 'https://github.com/<you>/agentgate/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Testing, evaluation and red-team benchmarks

Published, reproducible numbers are what separate this project from a demo; every claim in the README links to a test that proves it.

| Test layer | Tooling | What it proves | Gate |
| --- | --- | --- | --- |
| Unit | Go `testing`, table-driven tests | Parsers, detectors, policy input building | 80% coverage |
| Fuzz | Go native fuzzing on JSON-RPC parser and normalisers | No crash or bypass on malformed input | 10 min per PR, nightly 2 h |
| Policy | `opa test` | Every rule has allow and deny cases | 90% rule coverage |
| Integration | kind + Helm + sample MCP servers | Real agent traffic passes, blocks work end to end | All pass |
| Attack suite | Custom pytest suite of 100+ scenarios mapped to the threat table | Each threat is blocked or alerted | No regressions |
| Detection eval | Labelled dataset: attacks + benign tool outputs | Recall and false-positive rate per detector | Published per release |
| Load | k6 | Latency and throughput targets | p95 < 10 ms at 1,000 req/s per replica |
| Chaos | Kill OPA, kill upstream, network delay | Fail-closed behaviour, clean errors | Correct decision in 100% of cases |

**Evaluation dataset (`eval/`)**

- Attack samples: public prompt-injection datasets from Hugging Face (check each licence before including), plus hand-written MCP-specific cases: poisoned tool descriptions, injection inside GitHub issues, Jira tickets, web pages and PDF text.
- Benign samples: real-looking tool outputs (code, logs, issues, docs) that contain words like "ignore" or "system" without being attacks, to measure false positives honestly.
- Split into `dev` and a held-out `test` set; numbers in the README come from `test` only.

**Red-team exercise before v1.0**

- Run garak and promptfoo red-team configurations against an agent behind the gateway.
- Invite 2–3 peers (TU Wien security course mates, OWASP Vienna chapter members) to try to bypass it for a week; publish findings and fixes in `docs/red-team-2027.md`.

## Non-functional requirements and SLOs

| Area | Requirement |
| --- | --- |
| Latency | Added gateway latency p95 < 10 ms, p99 < 25 ms on rule-based path; ML sidecar adds ≤ 40 ms when enabled |
| Throughput | ≥ 1,000 tool calls/s per replica on 1 vCPU / 512 MiB |
| Availability | 99.9% monthly for the gateway service in the reference deployment (2+ replicas, PDB) |
| Footprint | Core image < 50 MB; memory < 256 MiB idle |
| Startup | Ready in < 5 s including policy bundle load |
| Scalability | Stateless data path; session and rate-limit state in Redis when > 1 replica |
| Compatibility | MCP spec revision 2025-06-18 and later; Claude Code, Cursor, VS Code Copilot, OpenAI Agents SDK tested |
| Data retention | Audit retention configurable (default 90 days); payload storage off by default (GDPR data minimisation) |
| Usability | Quick start in README works in ≤ 5 commands; every block message tells the user why and who to ask |
| Licence | Apache-2.0 (company-friendly, patent grant) |

## Compliance and framework mapping

Companies buy controls that map to frameworks they already report against; `docs/COMPLIANCE.md` gives this mapping with the feature that provides evidence.

| Framework | Relevant item | How the gateway helps |
| --- | --- | --- |
| OWASP Top 10 for LLM Applications (2025) | LLM01, LLM02, LLM03, LLM06, LLM10 | Injection detection, redaction, tool pinning, approval gates, rate and budget caps |
| MITRE ATLAS | AML.T0051 (LLM Prompt Injection), exfiltration techniques | Tags on audit events and Sigma rules |
| NIST AI RMF 1.0 | Govern, Map, Measure, Manage | Policy-as-code (Govern), tool inventory (Map), benchmarks (Measure), blocking and approvals (Manage) |
| EU AI Act | Logging, human oversight and robustness duties for high-risk systems | Hash-chained logs, human-in-the-loop, documented testing |
| NIS2 (Austria: NISG 2024 implementation) | Supply-chain security, incident detection | SBOM, signed releases, SIEM export |
| ISO/IEC 27001:2022 | A.5.15 access control, A.8.15 logging, A.8.16 monitoring, A.8.28 secure coding | RBAC, audit trail, monitoring, secure SDLC evidence |
| GDPR | Art. 5(1)(c) data minimisation, Art. 32 security of processing | PII redaction, payload logging off by default, encryption |

Note: the gateway supports compliance; it does not make a company compliant by itself. State this plainly in the docs, because reviewers distrust overclaiming.

## Repository structure and documentation set

A reviewer spends about 2 minutes on the README before deciding whether to look further, so the repository must answer "what, why, does it work, can I trust it" at the top level.

```text
agentgate/
├── cmd/agentgate/            # main binary
├── internal/
│   ├── proxy/                # stdio + Streamable HTTP transports, JSON-RPC
│   ├── policy/               # OPA embedding, bundle loader
│   ├── detect/               # normaliser, signatures, secrets, pii client
│   ├── pinning/              # tool-definition hashing and lock files
│   ├── approval/             # HITL workflow, Slack + webhook
│   ├── audit/                # hash-chained events, sinks
│   └── telemetry/            # Prometheus, OpenTelemetry
├── sidecars/ml-detector/     # Python, ONNX model, FastAPI
├── policies/                 # example Rego + tests
├── rules/                    # versioned signature packs, Sigma rules
├── deploy/
│   ├── helm/agentgate/
│   ├── compose/              # make demo
│   └── grafana/
├── terraform/aws/  terraform/azure/
├── eval/                     # datasets, benchmark runner
├── tests/attacks/            # 100+ attack scenarios
├── docs/                     # architecture, threat model, ADRs
└── .github/workflows/
```

**Documents that must exist at v1.0**

| File | Content |
| --- | --- |
| `README.md` | One-line pitch, 30-second GIF, quick start, feature table, benchmark numbers, architecture image, badges (CI, Scorecard, release, licence) |
| `docs/ARCHITECTURE.md` | Components, data flow, decision sequence, scaling |
| `docs/THREAT_MODEL.md` | STRIDE table, trust boundaries diagram, assumptions, out-of-scope |
| `docs/adr/` | Architecture Decision Records (e.g. ADR-001 Go for data path, ADR-002 OPA over custom DSL, ADR-003 fail-closed default) |
| `docs/COMPLIANCE.md` | Framework mapping from this spec |
| `BENCHMARKS.md` | Detection and latency results with exact commands to reproduce |
| `SECURITY.md` | Reporting process, supported versions |
| `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` | Contribution workflow, DCO sign-off |
| `CHANGELOG.md` | Generated per release |
| `docs/runbook.md` | Operating guide: upgrades, key rotation, incident steps, common errors |

## Company review readiness checklist

This is the list a security or platform team typically walks through before allowing an open-source tool into their environment; every item should be ticked before v1.0 is announced.

**Trust and security**

- [ ] Threat model published and linked from README
- [ ] Signed images and charts, SBOM and SLSA provenance on every release
- [ ] OpenSSF Scorecard ≥ 7.5 and a CII/OpenSSF Best Practices badge (passing level)
- [ ] No critical or high CVEs in the latest image
- [ ] SECURITY.md with private disclosure channel
- [ ] Fail-closed default documented and tested
- [ ] Red-team results published, including bypasses found and fixed

**Operability**

- [ ] Helm install works on a clean cluster in under 30 minutes
- [ ] Health checks, metrics, dashboards and runbook included
- [ ] Upgrade path documented and tested from previous minor version
- [ ] Configuration validated at startup with clear error messages

**Evidence that it works**

- [ ] Benchmark numbers reproducible with one command
- [ ] Demo video and public live demo online
- [ ] Integration tested with at least 3 agent clients and 5 popular MCP servers

**Project health**

- [ ] Apache-2.0 licence, DCO or CLA
- [ ] Semantic versioning, changelog, tagged releases
- [ ] Issue and PR templates; issues answered within 72 hours
- [ ] Roadmap visible in GitHub Projects
- [ ] At least one external contributor or user testimonial (real, with permission)

## Delivery roadmap

The plan delivers a working MVP in 4 weeks and a reviewable v1.0 in 12 weeks, at about 10–15 hours per week alongside study and work.

| Phase | Weeks | Scope | Exit gate |
| --- | --- | --- | --- |
| MVP | 1-4 | Proxy (stdio + HTTP), allow/deny, argument rules, audit log, rate limits, secret scan, injection rules, Compose demo | Gate MVP: FR-01 to FR-07 pass |
| Production features | 5-8 | OPA policy + hot reload, tool pinning, approvals via Slack, OIDC/mTLS, PII, SIEM export | Gate Beta: Helm install under 30 min |
| Hardening | 9-11 | Helm chart, Terraform, eval set + benchmarks, red-team week, threat model + docs, signed releases + SBOM | Gate v1.0: review checklist done |
| Launch | 12 | v1.0 release, demo video, blog, live demo site, LinkedIn, Show HN | - |

Each gate is a hard stop: the next phase starts only when its criteria pass in CI. Items that slip move to `ROADMAP.md` for v1.1 (multi-tenancy, MCP package scanner, LLM-assisted triage) rather than delaying the release.

Open question: the start date, which should be set around the winter break so that week 12 does not fall during travel.

## Risks, limitations and mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| Prompt-injection detection can never be 100% | Attackers bypass with novel phrasing | Defence in depth: least-privilege policies and approvals limit damage even when detection misses; say this openly in docs |
| False positives block real work | Developers route around the gateway | Shadow mode first, per-rule tuning, clear block messages, quick allow-list via PR |
| MCP spec changes (transports, auth) | Gateway breaks with new clients | Track spec releases; compatibility test matrix in CI; adapter layer per transport |
| Gateway becomes single point of failure | Agent work stops | 2+ replicas, PDB, HPA, documented fail-open emergency switch with alerting |
| Scope creep (DLP, SaaS, UI) | v1.0 never ships | Strict non-goals list; MVP in 4 weeks; everything else goes to `ROADMAP.md` |
| Solo maintainer capacity | Slow fixes, low trust | Automate releases and scans; automate boilerplate; invite co-maintainers early |
| Licence of third-party datasets/models | Legal blocker for companies | Only Apache/MIT/CC-BY assets; record each in `THIRD_PARTY.md` |

## References

- [Model Context Protocol specification](https://modelcontextprotocol.io/specification)
- [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)
- [MITRE ATLAS](https://atlas.mitre.org/)
- [Open Policy Agent](https://www.openpolicyagent.org/)
- [Microsoft Presidio](https://microsoft.github.io/presidio/)
- [SLSA framework](https://slsa.dev/)
- [OpenSSF Scorecard](https://github.com/ossf/scorecard)
- Related projects: [MCP-Bastion](https://pypi.org/project/mcp-bastion-python/4.0.0/), [AgentShield](https://github.com/limaronaldo/agentshield), [awesome-mcp-security](https://github.com/AIM-Intelligence/awesome-mcp-security)
