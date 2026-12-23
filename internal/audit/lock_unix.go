// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd

package audit

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// pathCanChange says that an open file can be renamed or deleted.
const pathCanChange = true

// openLocked opens the file for appending, creates it when it is missing, and
// takes an exclusive lock on it. The lock ends with the process. Only another
// flock respects it, so the file can be read.
func openLocked(path string) (*os.File, error) {
	// Reading is needed for the last byte.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- the operator chooses the path.
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) // #nosec G115 -- a file descriptor is an int
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	switch {
	case err == nil:
		return f, nil
	case errors.Is(err, syscall.EWOULDBLOCK):
		err = errInUse(path)
	default:
		err = fmt.Errorf("cannot lock %s: %w", path, err)
	}
	_ = f.Close()
	return nil, err
}
