// SPDX-License-Identifier: Apache-2.0

//go:build unix && !linux

package stdio

import (
	"os/exec"
	"syscall"
)

func prepare(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // also no terminal
	return nil
}
