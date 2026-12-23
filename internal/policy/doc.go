// SPDX-License-Identifier: Apache-2.0

// Package policy is stage 3 of the pipeline: it decides whether an agent may
// make a call.
//
// An [Evaluator] decides; [Interceptor] and [Filter] connect it to the pipeline
// (ADR-002). [AccessList] is the evaluator for the access section of
// gateway.yaml.
package policy
