// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"errors"
	"os"
	"syscall"
)

// pathCanChange says that an open file can be renamed or deleted. The share
// mode below prevents both.
const pathCanChange = false

const errSharingViolation = syscall.Errno(32) // ERROR_SHARING_VIOLATION

// openLocked opens the file for appending and creates it when it is missing.
// The access rights are those of os.OpenFile with O_RDWR and O_APPEND. The
// share mode lets others only read: while the file is open, nobody can open it
// for writing, empty, rename or delete it. This ends with the process.
func openLocked(path string) (*os.File, error) {
	const access = syscall.GENERIC_READ | // for the last byte
		syscall.FILE_APPEND_DATA | syscall.FILE_WRITE_ATTRIBUTES | syscall.STANDARD_RIGHTS_WRITE | syscall.SYNCHRONIZE
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(name, access, syscall.FILE_SHARE_READ, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if errors.Is(err, errSharingViolation) {
		return nil, errInUse(path)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}
