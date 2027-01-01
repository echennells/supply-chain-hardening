//go:build linux || darwin

package projectscan

import (
	"bytes"
	"errors"
	"fmt"
)

// Consume exactly the ordered records requested from git cat-file --batch.
// Never allocate for the declared blob size. Drain large binary objects while
// retaining only the prefix, with a separate cap on total transport work.
type batchWriter struct {
	files       []blob
	header      []byte
	body        []byte
	remaining   int
	done        int
	consume     func(string, []byte)
	contextDone <-chan struct{}
}

func (w *batchWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		select {
		case <-w.contextDone:
			return n - len(p), errors.New("scan canceled")
		default:
		}
		if len(w.files) == 0 {
			return n - len(p), errors.New("extra Git data")
		}
		f := w.files[0]
		if w.header == nil {
			w.header = []byte(fmt.Sprintf("%s blob %d\n", f.oid, f.size))
			w.remaining = f.size
			w.body = w.body[:0]
		}
		if len(w.header) > 0 {
			k := min(len(w.header), len(p))
			if !bytes.Equal(p[:k], w.header[:k]) {
				return n - len(p), errors.New("unexpected Git object")
			}
			p = p[k:]
			w.header = w.header[k:]
			continue
		}
		if w.remaining > 0 {
			k := min(w.remaining, len(p))
			w.body = append(w.body, p[:min(k, f.keep-len(w.body))]...)
			w.remaining -= k
			p = p[k:]
			continue
		}
		if p[0] != '\n' {
			return n - len(p), errors.New("missing Git delimiter")
		}
		w.consume(f.name, w.body)
		w.done++
		p = p[1:]
		w.header = nil
		w.files = w.files[1:]
	}
	return n, nil
}
