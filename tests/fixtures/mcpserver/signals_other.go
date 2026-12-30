// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package main

import "os/exec"

func ignoreSignals() {}

func detach(*exec.Cmd) {}
