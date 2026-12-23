// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

// maxKeyBytes bounds the work for a presented key.
const maxKeyBytes = 512

const (
	ruleUnauthenticated   = "identity.unauthenticated"
	reasonUnauthenticated = "authentication failed: missing or unknown agent key"
	authByAPIKey          = "api_key"
)

// Static authenticates agents by the static keys in gateway.yaml. It is
// immutable and safe for concurrent use. The zero value denies every call.
type Static struct {
	agents []pipeline.Identity
	hashes []keyHash
}

type keyHash struct {
	hash  config.KeyHash
	agent int // index in agents
}

// NewStatic returns the stage-1 interceptor for the agents of the
// configuration. It rejects a missing or duplicate name, an agent without a
// hash, the hash of an empty key, and a hash that two agents share; config.Load
// rejects these too and also checks the form of names and groups. Without
// agents it logs a warning, because every call is then denied. A nil logger
// means slog.Default().
func NewStatic(agents []config.Agent, logger *slog.Logger) (*Static, error) {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Static{}
	names := make(map[string]bool, len(agents))
	emptyKey := sha256.Sum256(nil)
	for i, a := range agents {
		if a.Name == "" || names[a.Name] {
			return nil, fmt.Errorf("identity: agent %d has a missing or duplicate name", i)
		}
		names[a.Name] = true
		if len(a.KeySHA256) == 0 {
			return nil, fmt.Errorf("identity: agent %q has no key hash", a.Name)
		}
		for _, h := range a.KeySHA256 {
			if !h.IsSet() {
				return nil, fmt.Errorf("identity: agent %q has an unset key hash", a.Name)
			}
			if h.Match(emptyKey) == 1 {
				return nil, fmt.Errorf("identity: agent %q has the hash of an empty key", a.Name)
			}
			for _, other := range s.hashes {
				if other.agent != i && other.hash.Equal(h) {
					return nil, errors.New("identity: two agents have the same key hash")
				}
			}
			s.hashes = append(s.hashes, keyHash{hash: h, agent: i})
		}
		s.agents = append(s.agents, pipeline.Identity{Agent: a.Name, Groups: slices.Clone(a.Groups), AuthBy: authByAPIKey})
	}
	if len(agents) == 0 {
		logger.Warn("no agents are configured: every call will be denied")
	}
	return s, nil
}

// Name implements pipeline.Interceptor.
func (*Static) Name() string { return "identity" }

// Stage implements pipeline.Interceptor.
func (*Static) Stage() pipeline.Stage { return pipeline.StageAuthenticate }

// Handle sets cc.Identity when the key of the call belongs to an agent, and
// denies the call otherwise. User stays empty: a static key names no person.
func (s *Static) Handle(_ context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
	agent, ok := s.find(cc.Credentials.APIKey)
	if !ok {
		return pipeline.Deny(ruleUnauthenticated, reasonUnauthenticated), nil
	}
	id := s.agents[agent]
	id.Groups = slices.Clone(id.Groups)
	cc.Identity = id
	return pipeline.Allow(), nil
}

// find returns the agent that key belongs to. It compares with every hash and
// does not stop at a match, so the time does not depend on which key matches or
// how close a guess is. An empty or over-long key takes the same path; its
// result is dropped.
func (s *Static) find(key string) (agent int, ok bool) {
	usable := key != "" && len(key) <= maxKeyBytes
	if !usable {
		key = ""
	}
	sum := sha256.Sum256([]byte(key))
	found := 0 // index + 1
	for _, h := range s.hashes {
		found = subtle.ConstantTimeSelect(h.hash.Match(sum), h.agent+1, found)
	}
	return found - 1, usable && found > 0
}
