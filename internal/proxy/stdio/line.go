// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"bufio"
	"errors"
	"io"
)

// keepBuffer is the largest buffer that a lineReader keeps for the next line.
const keepBuffer = 64 << 10

// lineReader reads lines of a limited length. It never holds more than that.
type lineReader struct {
	r    *bufio.Reader
	most int
	buf  []byte
}

func newLineReader(r io.Reader, most int) *lineReader {
	return &lineReader{r: bufio.NewReaderSize(r, 32<<10), most: most}
}

// next returns the next line without its end (LF or CRLF). It stays valid until the
// next call. Of a line that is too long it returns the start, and the rest is read
// and thrown away. At the end of input, line is the text after the last line feed.
func (l *lineReader) next() (line []byte, tooLong bool, err error) {
	if cap(l.buf) > keepBuffer {
		l.buf = nil
	}
	l.buf = l.buf[:0]
	for {
		part, err := l.r.ReadSlice('\n')
		ended := err == nil
		if ended {
			part = part[:len(part)-1]
		}
		// One byte more than the limit, because it can be the CR of the line end.
		room := l.most + 1 - len(l.buf)
		if len(part) > room {
			part, tooLong = part[:room], true
		}
		l.buf = append(l.buf, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		line = l.buf
		if n := len(line); ended && !tooLong && n > 0 && line[n-1] == '\r' {
			line = line[:n-1]
		}
		if len(line) > l.most {
			line, tooLong = line[:l.most], true
		}
		return line, tooLong, err
	}
}

// blank reports whether line has only JSON whitespace.
func blank(line []byte) bool {
	for _, c := range line {
		if c != ' ' && c != '\t' && c != '\r' {
			return false
		}
	}
	return true
}
