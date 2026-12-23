// SPDX-License-Identifier: Apache-2.0

//go:build !(darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd || windows)

package audit

import (
	"errors"
	"fmt"
	"os"
)

const pathCanChange = true

// openLocked refuses: without a lock, two processes could damage each other's
// events. The stdout sink works on these systems.
func openLocked(path string) (*os.File, error) {
	return nil, fmt.Errorf("cannot lock %s on this system: %w", path, errors.ErrUnsupported)
}
