// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !windows

package stdio

import (
	"errors"
	"os/exec"
)

type tree struct{}

func prepare(*exec.Cmd) error {
	return errors.New("stdio: AgentGate cannot contain a process on this system, so it starts none")
}

func contain(*exec.Cmd) (*tree, error) { return &tree{}, nil }
func (*tree) terminate() bool          { return false }
func (*tree) kill()                    {}
func (*tree) free()                    {}
