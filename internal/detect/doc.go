// SPDX-License-Identifier: Apache-2.0

// Package detect holds the scanners that look for prompt injection in the
// content of a call: detect.arguments at stage 4 and detect.result at stage 6.
//
// A scanner walks the raw JSON of the payload, so a member that no typed view
// knows cannot be missed. Every string value and every member name goes through
// internal/detect/normalise and internal/detect/signature.
//
// The texts of the content blocks of a tool result are matched as one text,
// because a model reads them as one. Every other string is matched on its own,
// and so is every text found in base64 or in Unicode tag characters, and every
// other reading of a text: without HTML tags, for example.
//
// What cannot be scanned completely is denied, whatever the configured action:
// detect.too_large and detect.unprocessable. These are decisions and not errors,
// so fail-open never covers them.
//
// All scans of one call share one time limit, and only some scans run at once. A call
// that runs out of time is denied with detect.timeout, for the same reason.
//
// docs/detection.md describes what is found, what is not, and known false
// positives.
package detect
