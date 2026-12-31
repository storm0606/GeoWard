// Package stream 顺序读取大型本地地域库，Linux 上尽力回收已读取的文件缓存。
package stream

import "os"

type Reader struct {
	file            *os.File
	offset, advised int64
}

func New(f *os.File) *Reader { advise(f, 0, 0, 2); return &Reader{file: f} }
func (r *Reader) Read(p []byte) (int, error) {
	n, e := r.file.Read(p)
	r.offset += int64(n)
	// 按 4 MiB 批丢弃已完成的页（不是刚好读取的最后一页）。
	const chunk = 4 << 20
	if r.offset-r.advised >= chunk {
		length := (r.offset - r.advised) / chunk * chunk
		advise(r.file, r.advised, length, 4)
		r.advised += length
	}
	return n, e
}
func (r *Reader) Finish() {
	if r.offset > r.advised {
		advise(r.file, r.advised, r.offset-r.advised, 4)
	}
}
