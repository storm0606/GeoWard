//go:build !linux || (!amd64 && !arm64)

package stream

import "os"

func advise(_ *os.File, _, _ int64, _ uintptr) {}
