// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"os/exec"
	"syscall"
)

func prepare(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:    true,            // also no terminal, where it could ask for passwords
		Pdeathsig: syscall.SIGKILL, // when the gateway is killed; only for this process
	}
	return nil
}
