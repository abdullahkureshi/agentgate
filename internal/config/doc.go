// SPDX-License-Identifier: Apache-2.0

// Package config loads and validates the gateway configuration file,
// gateway.yaml.
//
// [Load] reads the file (at most [MaxFileSize] bytes), parses a single YAML
// document, validates it against schemas/gateway.schema.json (JSON Schema
// draft 2020-12), decodes it strictly (unknown keys are errors), applies
// defaults, expands secret references and runs the cross-field checks the
// schema cannot express. Any problem makes Load fail: the gateway fails
// closed and refuses to start with an invalid configuration (ADR-003).
//
// Errors are returned as one [*ValidationError] that lists every problem with
// its field path, for example "upstreams[1].url: required when transport is
// http". Structural problems (schema) are reported first; the cross-field
// checks run only on a document that matches the schema.
//
// [LoadStdio] does the same for a gateway process that serves one stdio upstream.
//
// # Secrets
//
// Secrets are never written in gateway.yaml. A secret field holds exactly one
// environment variable reference, ${ENV_NAME}, which Load replaces with the
// variable's value. The secret fields are:
//
//   - upstreams[].token
//   - upstreams[].env, every value
//   - approvals.webhook_url
//   - approvals.signing_secret
//
// A ${...} reference anywhere else is an error, as is an inline value or an
// unset or empty variable in a secret field. Error messages name the field
// and the variable, never a value. A [Secret] prints as "[REDACTED]". Key names
// are repeated in messages when they have only letters, digits and "._/-".
//
// Agent keys are never written in the file either, only their hashes. A key
// anywhere in it, also in a comment, is an error that names the line.
//
// The package imports nothing from internal/; stage packages read their own
// section types from here.
package config
