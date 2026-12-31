// SPDX-License-Identifier: Apache-2.0

//go:build unix

package stdio

import (
	"os/exec"
	"syscall"
)

// tree is a process group. The server leads it, because prepare gives it a session
// of its own. The processes that it starts belong to it too, unless they make a
// session of their own.
type tree struct{ group int }

func contain(cmd *exec.Cmd) (*tree, error) {
	// Start returns after the exec, so the session exists already.
	return &tree{group: cmd.Process.Pid}, nil
}

func (t *tree) terminate() bool { return syscall.Kill(-t.group, syscall.SIGTERM) == nil }

func (t *tree) kill() { _ = syscall.Kill(-t.group, syscall.SIGKILL) }

func (*tree) free() {}
