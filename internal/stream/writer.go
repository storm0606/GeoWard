package stream

import "os"

// Writer 分段同步地域源写入并尽力释放已完成的页缓存，防止大型数据导入挤占低内存服务。
type Writer struct {
	file            *os.File
	offset, advised int64
}

func NewWriter(f *os.File) *Writer { return &Writer{file: f} }
func (w *Writer) Write(p []byte) (int, error) {
	n, e := w.file.Write(p)
	w.offset += int64(n)
	if e != nil {
		return n, e
	}
	if w.offset-w.advised >= 4<<20 {
		if e = w.file.Sync(); e != nil {
			return n, e
		}
		const chunk = 4 << 20
		length := (w.offset - w.advised) / chunk * chunk
		advise(w.file, w.advised, length, 4)
		w.advised += length
	}
	return n, nil
}
func (w *Writer) Finish() error {
	if e := w.file.Sync(); e != nil {
		return e
	}
	if w.offset > w.advised {
		advise(w.file, w.advised, w.offset-w.advised, 4)
	}
	return nil
}
