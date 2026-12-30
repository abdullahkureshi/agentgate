// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"log/slog"

	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/detect"
	"github.com/abdullahkureshi/agentgate/internal/identity"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/policy"
)

// built says which detectors this version has. An entry becomes true together with
// its interceptor in detectors.
var built = struct{ secrets, pii, injection, ml bool }{injection: true}

// detectors returns the interceptors of the content scanners that are switched on.
// An error stops the start.
func detectors(cfg *config.Config, log *slog.Logger) ([]pipeline.Interceptor, error) {
	return detect.NewScanners(cfg.Detectors.Injection, log)
}

// stages returns all interceptors in the order in which they run within a stage.
func stages(cfg *config.Config, log *slog.Logger) ([]pipeline.Interceptor, error) {
	login, err := identity.NewStatic(cfg.Agents, log)
	if err != nil {
		return nil, err
	}
	access, err := policy.NewAccessList(cfg.Access, log)
	if err != nil {
		return nil, err
	}
	scanners, err := detectors(cfg, log)
	if err != nil {
		return nil, err
	}
	if len(scanners) == 0 {
		log.Warn("no detector is on: the content of calls and results is not checked")
	}
	all := append([]pipeline.Interceptor{login, policy.NewInterceptor(access)}, scanners...)
	// The filter is last, so that the outcome names a real finding first.
	return append(all, policy.NewFilter(access)), nil
}
