// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"
)

// Names and values of the Windows API.
const (
	createSuspended        = 0x00000004
	createNoWindow         = 0x08000000
	th32csSnapThread       = 0x00000004
	threadSuspendResume    = 0x0002
	jobExtendedLimitInfo   = 9
	jobLimitKillOnJobClose = 0x00002000
	resumeFailed           = 0xFFFFFFFF
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	createJobObject          = kernel32.NewProc("CreateJobObjectW")
	setInformationJobObject  = kernel32.NewProc("SetInformationJobObject")
	assignProcessToJobObject = kernel32.NewProc("AssignProcessToJobObject")
	terminateJobObject       = kernel32.NewProc("TerminateJobObject")
	thread32First            = kernel32.NewProc("Thread32First")
	thread32Next             = kernel32.NewProc("Thread32Next")
	openThread               = kernel32.NewProc("OpenThread")
	resumeThread             = kernel32.NewProc("ResumeThread")
)

// jobLimits is JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
type jobLimits struct {
	perProcessUserTime, perJobUserTime                   int64
	limitFlags                                           uint32
	minimumWorkingSet, maximumWorkingSet                 uintptr
	activeProcessLimit                                   uint32
	affinity                                             uintptr
	priorityClass, schedulingClass                       uint32
	ioCounters                                           [6]uint64
	processMemory, jobMemory, peakProcess, peakJobMemory uintptr
}

// On 64-bit systems the struct has 144 bytes; a wrong size does not compile.
const is64Bit = ^uintptr(0) >> 63

var _ = [1]struct{}{}[(unsafe.Sizeof(jobLimits{})-144)*is64Bit]

// threadEntry is THREADENTRY32.
type threadEntry struct {
	size, usage, threadID, ownerProcessID uint32
	basePriority, deltaPriority           int32
	flags                                 uint32
}

// tree is a job object. Windows ends all its processes when the last handle to it
// closes, so also when the gateway is killed.
type tree struct{ job syscall.Handle }

func prepare(cmd *exec.Cmd) error {
	// Suspended, so that it cannot start another process before it is in the job.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createSuspended | createNoWindow}
	return nil
}

func contain(cmd *exec.Cmd) (*tree, error) {
	t, err := newJob()
	if err == nil {
		withErr := cmd.Process.WithHandle(func(h uintptr) {
			err = result("AssignProcessToJobObject", assignProcessToJobObject, uintptr(t.job), h)
		})
		if err = errors.Join(withErr, err); err == nil {
			err = resume(uint32(cmd.Process.Pid))
		}
		if err != nil {
			_ = syscall.CloseHandle(t.job)
		}
	}
	if err != nil {
		_ = cmd.Process.Kill()
		return nil, fmt.Errorf("cannot contain the process: %w", err)
	}
	return t, nil
}

func newJob() (*tree, error) {
	h, _, err := createJobObject.Call(0, 0)
	if h == 0 {
		return nil, fmt.Errorf("CreateJobObject: %w", err)
	}
	limits := jobLimits{limitFlags: jobLimitKillOnJobClose}
	if err := result("SetInformationJobObject", setInformationJobObject, h, jobExtendedLimitInfo, uintptr(unsafe.Pointer(&limits)), unsafe.Sizeof(limits)); err != nil {
		_ = syscall.CloseHandle(syscall.Handle(h))
		return nil, err
	}
	return &tree{job: syscall.Handle(h)}, nil
}

// result calls a function that returns 0 when it fails.
//
//go:uintptrescapes
func result(name string, f *syscall.LazyProc, args ...uintptr) error {
	if r, _, err := f.Call(args...); r == 0 {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// resume starts the threads of a process that was created suspended. os/exec does
// not keep the handle of the first one.
func resume(pid uint32) error {
	snap, err := syscall.CreateToolhelp32Snapshot(th32csSnapThread, 0)
	if err != nil {
		return fmt.Errorf("CreateToolhelp32Snapshot: %w", err)
	}
	defer func() { _ = syscall.CloseHandle(snap) }()
	resumed := false
	e := threadEntry{size: uint32(unsafe.Sizeof(threadEntry{}))}
	err = result("Thread32First", thread32First, uintptr(snap), uintptr(unsafe.Pointer(&e)))
	for ; err == nil; err = result("Thread32Next", thread32Next, uintptr(snap), uintptr(unsafe.Pointer(&e))) {
		if e.ownerProcessID != pid {
			continue
		}
		h, _, err := openThread.Call(threadSuspendResume, 0, uintptr(e.threadID))
		if h == 0 {
			return fmt.Errorf("OpenThread: %w", err)
		}
		before, _, err := resumeThread.Call(h)
		_ = syscall.CloseHandle(syscall.Handle(h))
		if uint32(before) == resumeFailed {
			return fmt.Errorf("ResumeThread: %w", err)
		}
		resumed = resumed || before > 0
	}
	if !errors.Is(err, syscall.ERROR_NO_MORE_FILES) {
		return err
	}
	if !resumed {
		return errors.New("the process has no suspended thread")
	}
	return nil
}

// terminate: a program without a console gets no signal that asks it to end.
func (*tree) terminate() bool { return false }

func (t *tree) kill() {
	_, _, _ = terminateJobObject.Call(uintptr(t.job), 1)
}

func (t *tree) free() { _ = syscall.CloseHandle(t.job) }
