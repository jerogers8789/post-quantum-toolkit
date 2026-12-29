//go:build windows

package pqfile

import (
	"syscall"
	"unsafe"
)

func renameReplace(tmp, dst string) error {
	from, err := syscall.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	to, err := syscall.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("MoveFileExW")
	const moveFileReplaceExisting = 0x1
	r1, _, callErr := proc.Call(uintptr(unsafe.Pointer(from)), uintptr(unsafe.Pointer(to)), moveFileReplaceExisting)
	if r1 == 0 {
		return callErr
	}
	return nil
}
