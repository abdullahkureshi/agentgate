// SPDX-License-Identifier: Apache-2.0

// Package gateway builds a running gateway from gateway.yaml: identity, access
// list, detectors, audit log, pipeline and transport. It is the only package that
// knows all of them, and only cmd/agentgate imports it.
//
// stages.go is the one place that decides which interceptors run. missing.go
// refuses settings that this version cannot honour, so that nobody relies on a
// protection that is not there.
package gateway
