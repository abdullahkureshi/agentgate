// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
)

// OpenFile returns the recorder "audit.file", which appends to the file at
// path. It creates the file with mode 0600, but not its directory. The path
// must be a regular file, not a symbolic link (a link in the path of the
// directory is followed), and on Unix not writable by the group or others.
//
// Only one process can have the file open for writing: OpenFile returns an
// error when another one has it. Others can read it. When the path no longer
// names the open file, for example after a rename, the recorder is not ready and
// writes nothing. Windows does not let anyone rename or delete the open file.
//
// It writes the first event of a new chain and returns an error when that fails.
// Events are written straight to the operating system, one write per event. They
// survive a crash of the gateway, but are not synced to the disk one by one.
func OpenFile(path string, opts Options) (*Recorder, error) {
	return openFile(path, opts, func(f *os.File) io.Writer { return f })
}

// openFile takes the writer for the open file, so that tests can break it.
func openFile(path string, opts Options, writer func(*os.File) io.Writer) (*Recorder, error) {
	r, err := newRecorder("audit.file", opts)
	if err != nil {
		return nil, err
	}
	f, torn, err := openLog(path)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	r.w, r.torn = writer(f), torn
	if pathCanChange {
		r.check = func() error { return checkPath(path, f) }
	}
	r.close = func() error { return errors.Join(f.Sync(), f.Close()) }
	if err := r.start(opts.Version); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			go func() { _ = f.Close() }() // it can wait for the write that hangs
		} else {
			_ = f.Close()
		}
		return nil, err
	}
	return r, nil
}

// openLog opens and locks the file for appending. torn reports that its last line has no
// line feed, for example after a crash.
func openLog(path string) (f *os.File, torn bool, err error) {
	// Before opening: opening a link would create its target, and opening a
	// named pipe can block.
	if fi, err := os.Lstat(path); err == nil {
		if err := checkLog(path, fi); err != nil {
			return nil, false, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	f, err = openLocked(path)
	if err != nil {
		return nil, false, err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			f = nil
		}
	}()
	// After opening: the path could have been replaced in between.
	opened, err := f.Stat()
	if err != nil {
		return f, false, err
	}
	if err := checkLog(path, opened); err != nil {
		return f, false, err
	}
	if err := checkPath(path, f); err != nil {
		return f, false, err
	}
	if opened.Size() == 0 {
		return f, false, nil
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], opened.Size()-1); err != nil {
		return f, false, err
	}
	return f, last[0] != '\n', nil
}

func errInUse(path string) error {
	return fmt.Errorf("%s is in use by another process: every gateway needs its own audit file", path)
}

// checkPath reports an error unless path itself, not a link at that place,
// names the open file f.
func checkPath(path string, f *os.File) error {
	opened, err := f.Stat()
	if err != nil {
		return fmt.Errorf("cannot check the open log file: %w", err)
	}
	named, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("the open log file is no longer at %s: it was renamed or deleted; move it back or restart the gateway", path)
	case err != nil:
		return fmt.Errorf("cannot check the open log file: %w", err)
	case !os.SameFile(opened, named):
		return fmt.Errorf("%s is no longer the open log file: it was replaced; move the old file back or restart the gateway", path)
	}
	return nil
}

func checkLog(path string, fi os.FileInfo) error {
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%s is a symbolic link", path)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", path)
	case runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s can be written by the group or others (mode %04o)", path, fi.Mode().Perm())
	}
	return nil
}
