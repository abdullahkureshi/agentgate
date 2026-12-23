// SPDX-License-Identifier: Apache-2.0

// Package identity is stage 1 of the pipeline: it finds out which agent sends
// a call.
//
// [Static] checks the static keys of gateway.yaml. The transport puts the key
// exactly as the client sent it, without trimming, in
// pipeline.Credentials.APIKey; Static reads no other credential. The
// configuration holds only SHA-256 hashes of keys. A hash without salt is safe
// only for random keys, so make them with [GenerateKey] and never hash a
// password.
//
// Every refusal has the same rule ID and reason, whether the key is missing,
// empty, too long or unknown.
package identity
