// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

// TestStdioCtrlBreak: Ctrl+C cannot be sent to one process group, but Go treats
// Ctrl+Break in the same way.
func TestStdioCtrlBreak(t *testing.T) {
	const ctrlBreak = 1
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	if codePage, _, _ := kernel32.NewProc("GetConsoleCP").Call(); codePage == 0 {
		t.Skip("the test has no console")
	}
	stopBySignal(t, func(cmd *exec.Cmd) {
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
	}, func(p *os.Process) error {
		if ok, _, err := kernel32.NewProc("GenerateConsoleCtrlEvent").Call(ctrlBreak, uintptr(p.Pid)); ok == 0 {
			return fmt.Errorf("GenerateConsoleCtrlEvent: %w", err)
		}
		return nil
	})
}
