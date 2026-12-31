//go:build linux && (amd64 || arm64)

package stream

import (
	"os"
	"syscall"
)

func advise(f *os.File, offset, length int64, advice uintptr) {
	// POSIX_FADV_SEQUENTIAL / POSIX_FADV_DONTNEED。失败不影响读取正确性。
	_, _, _ = syscall.Syscall6(syscall.SYS_FADVISE64, f.Fd(), uintptr(offset), uintptr(length), advice, 0, 0)
}
