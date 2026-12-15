package lan

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// StreamFilter turns raw llama.cpp token byte pieces into clean UTF-8 Ruby code
// deltas. It buffers incomplete multi-byte UTF-8 sequences across token
// boundaries, strips leading newlines, rejects control bytes (\x00, \x1b), and
// stops cleanly before a closing markdown fence (\n``` or \r\n```) even when
// the fence is split across tokens.
type StreamFilter struct {
	pendingUTF8 []byte
	hold        string
	started     bool
	emitted     bool
	closed      bool
	failed      bool
}

// Feed consumes raw bytes produced for one token and invokes emit for each
// safe, complete UTF-8 text chunk. When the closing markdown fence is seen,
// closed returns true and generation should stop.
func (f *StreamFilter) Feed(raw []byte, emit func(string) error) (closed bool, err error) {
	if f.closed {
		return true, nil
	}
	if f.failed {
		return false, ErrIncomplete
	}
	if len(raw) == 0 {
		return false, nil
	}

	f.pendingUTF8 = append(f.pendingUTF8, raw...)
	var decoded bytes.Buffer
	for len(f.pendingUTF8) > 0 {
		if !utf8.FullRune(f.pendingUTF8) {
			break
		}
		r, size := utf8.DecodeRune(f.pendingUTF8)
		if r == utf8.RuneError && size == 1 {
			f.failed = true
			return false, ErrIncomplete
		}
		if r == 0 || r == 0x1b {
			f.failed = true
			return false, ErrIncomplete
		}
		decoded.Write(f.pendingUTF8[:size])
		f.pendingUTF8 = f.pendingUTF8[size:]
	}

	if decoded.Len() == 0 {
		return false, nil
	}

	return f.processText(decoded.String(), emit)
}

func (f *StreamFilter) processText(text string, emit func(string) error) (bool, error) {
	buf := f.hold + text
	f.hold = ""

	if !f.started {
		buf = strings.TrimLeft(buf, "\r\n")
		if buf == "" {
			return false, nil
		}
		// Guard against an immediate closing fence (empty code block).
		if strings.HasPrefix(buf, "```") {
			f.closed = true
			return true, nil
		}
		if buf == "`" || buf == "``" {
			f.hold = buf
			return false, nil
		}
		f.started = true
	}

	if idx := findClosingFence(buf); idx >= 0 {
		before := strings.TrimRight(buf[:idx], " \t\r\n")
		if before != "" {
			if err := f.emitChunk(before, emit); err != nil {
				return false, err
			}
		}
		f.closed = true
		return true, nil
	}

	holdLen := fencePrefixSuffixLen(buf)
	safe := buf[:len(buf)-holdLen]
	f.hold = buf[len(buf)-holdLen:]
	if safe != "" {
		if err := f.emitChunk(safe, emit); err != nil {
			return false, err
		}
	}
	return false, nil
}

// Finish flushes any remaining buffered bytes on end-of-generation.
// It returns ErrIncomplete if a dangling UTF-8 byte remains or if no
// non-whitespace code was produced.
func (f *StreamFilter) Finish(emit func(string) error) error {
	if f.failed {
		return ErrIncomplete
	}
	if len(f.pendingUTF8) > 0 {
		f.failed = true
		return ErrIncomplete
	}
	if !f.closed && f.hold != "" {
		rem := f.hold
		f.hold = ""
		if !f.started {
			rem = strings.TrimLeft(rem, "\r\n")
		}
		if !strings.HasPrefix(rem, "```") {
			if idx := findClosingFence(rem); idx >= 0 {
				rem = rem[:idx]
			}
			rem = strings.TrimRight(rem, " \t\r\n")
			if rem != "" {
				if err := f.emitChunk(rem, emit); err != nil {
					return err
				}
			}
		}
	}
	if !f.emitted {
		return ErrIncomplete
	}
	return nil
}

func (f *StreamFilter) emitChunk(s string, emit func(string) error) error {
	if strings.TrimSpace(s) != "" {
		f.emitted = true
	}
	if emit == nil {
		return nil
	}
	return emit(s)
}

func findClosingFence(s string) int {
	iLF := strings.Index(s, "\n```")
	iCRLF := strings.Index(s, "\r\n```")
	switch {
	case iLF >= 0 && iCRLF >= 0:
		if iCRLF < iLF {
			return iCRLF
		}
		return iLF
	case iCRLF >= 0:
		return iCRLF
	default:
		return iLF
	}
}

// fencePrefixSuffixLen returns the length of the longest suffix of s that is a
// strict prefix of "\n```" or "\r\n```".
func fencePrefixSuffixLen(s string) int {
	candidates := [...]string{"\r\n``", "\r\n`", "\r\n", "\n``", "\n`", "\n", "\r"}
	for _, suf := range candidates {
		if strings.HasSuffix(s, suf) {
			return len(suf)
		}
	}
	return 0
}
