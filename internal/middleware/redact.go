package middleware

import (
	"bytes"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	DefaultRollingBufferSize = 4096
)

type RollingBuffer struct {
	data []byte
	size int
}

func NewRollingBuffer(size int) *RollingBuffer {
	if size <= 0 {
		size = DefaultRollingBufferSize
	}
	return &RollingBuffer{
		data: make([]byte, 0, size),
		size: size,
	}
}

func (rb *RollingBuffer) Add(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	rb.data = append(rb.data, chunk...)
	rb.trim()
}

func (rb *RollingBuffer) Size() int {
	return len(rb.data)
}

func (rb *RollingBuffer) Bytes() []byte {
	return rb.data
}

func (rb *RollingBuffer) Scan(detector *SecretDetector) []Finding {
	if len(rb.data) == 0 {
		return nil
	}
	return detector.Scan(rb.data)
}

func (rb *RollingBuffer) Reset() {
	rb.data = rb.data[:0]
}

func (rb *RollingBuffer) trim() {
	if len(rb.data) <= rb.size {
		return
	}
	excess := len(rb.data) - rb.size
	cut := excess
	for cut < len(rb.data) {
		_, rsize := utf8.DecodeRune(rb.data[cut:])
		if rsize == 0 {
			rsize = 1
		}
		if cut+rsize > rb.size {
			break
		}
		cut += rsize
	}
	if cut > len(rb.data) {
		cut = len(rb.data)
	}
	copy(rb.data, rb.data[cut:])
	rb.data = rb.data[:len(rb.data)-cut]
}

func (rb *RollingBuffer) TrimSuffixByte(b byte) {
	for len(rb.data) > 0 && rb.data[len(rb.data)-1] == b {
		rb.data = rb.data[:len(rb.data)-1]
	}
}

type rollingRedactor struct {
	detector *SecretDetector
}

func (rr *rollingRedactor) RedactWithRolling(event, rollingWindow []byte) ([]byte, []byte) {
	combined := make([]byte, 0, len(rollingWindow)+len(event))
	combined = append(combined, rollingWindow...)
	combined = append(combined, event...)

	findings := rr.detector.Scan(combined)
	if len(findings) == 0 {
		return event, combined
	}

	sort.Slice(findings, func(i, j int) bool {
		return findings[i].StartPos < findings[j].StartPos
	})

	eventStart := len(rollingWindow)
	eventEnd := len(combined)
	eventDataStart := eventStart
	eventDataEnd := eventEnd

	result := make([]byte, 0, len(event))
	pos := eventDataStart

	for _, f := range findings {
		fStart := f.StartPos
		fEnd := f.EndPos

		if fEnd <= eventDataStart {
			continue
		}
		if fStart >= eventDataEnd {
			continue
		}
		if fStart < eventDataStart {
			fStart = eventDataStart
		}
		if fEnd > eventDataEnd {
			fEnd = eventDataEnd
		}
		if fStart >= fEnd || fEnd <= pos {
			continue
		}
		if fStart < pos {
			fStart = pos
		}
		if fStart >= fEnd {
			continue
		}

		result = append(result, combined[pos:fStart]...)
		result = append(result, []byte("[REDACTED:"+f.Pattern+"]")...)
		pos = fEnd
	}

	if pos < eventDataEnd {
		result = append(result, combined[pos:eventDataEnd]...)
	}

	remaining := combined[eventDataEnd:]
	return result, remaining
}

type RedactionMiddleware struct {
	detector *SecretDetector
}

func NewRedactionMiddleware() *RedactionMiddleware {
	return &RedactionMiddleware{
		detector: NewSecretDetector(),
	}
}

type redactResponseWriter struct {
	http.ResponseWriter
	buf             *bytes.Buffer
	status          int
	wroteHeader     bool
	forwardedHeader bool
	isSSE           bool
	detector        *SecretDetector
	rollingBuffer   *RollingBuffer
	rollingWindow   []byte
}

func (w *redactResponseWriter) WriteHeader(status int) {
	w.status = status
	w.wroteHeader = true

	ct := w.ResponseWriter.Header().Get("Content-Type")
	if strings.HasPrefix(ct, "text/event-stream") {
		w.isSSE = true
		w.ResponseWriter.WriteHeader(status)
		w.forwardedHeader = true
	}
}

func (w *redactResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		ct := w.ResponseWriter.Header().Get("Content-Type")
		if strings.HasPrefix(ct, "text/event-stream") {
			w.isSSE = true
			w.ResponseWriter.WriteHeader(http.StatusOK)
			w.forwardedHeader = true
		}
		w.status = http.StatusOK
		w.wroteHeader = true
	}

	n, err := w.buf.Write(b)
	if err != nil {
		return n, err
	}

	if w.isSSE {
		w.processSSEEvents()
	}
	return n, nil
}

func (w *redactResponseWriter) processSSEEvents() {
	rr := &rollingRedactor{detector: w.detector}
	for {
		data := w.buf.Bytes()
		idx := bytes.Index(data, []byte("\n\n"))
		if idx == -1 {
			return
		}
		end := idx + 2
		event := make([]byte, end)
		copy(event, data[:end])

		w.buf.Next(end)

		redacted, newWindow := rr.RedactWithRolling(event, w.rollingWindow)
		w.rollingWindow = newWindow

		w.ResponseWriter.Write(redacted)
		if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
			flusher.Flush()
		}
	}
}

func (w *redactResponseWriter) flushRemaining() {
	if w.buf.Len() == 0 {
		return
	}
	remaining := w.buf.Bytes()
	if len(w.rollingWindow) > 0 {
		combined := make([]byte, 0, len(w.rollingWindow)+len(remaining))
		combined = append(combined, w.rollingWindow...)
		combined = append(combined, remaining...)
		redacted := w.detector.Redact(combined)
		w.ResponseWriter.Write(redacted)
	} else {
		redacted := w.detector.Redact(remaining)
		w.ResponseWriter.Write(redacted)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *redactResponseWriter) forwardStatus() {
	if !w.forwardedHeader {
		w.ResponseWriter.WriteHeader(w.status)
		w.forwardedHeader = true
	}
}

func (r *RedactionMiddleware) RedactResponses(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		wrapper := &redactResponseWriter{
			ResponseWriter: w,
			buf:             &bytes.Buffer{},
			status:          http.StatusOK,
			detector:        r.detector,
			rollingBuffer:   NewRollingBuffer(DefaultRollingBufferSize),
			rollingWindow:   make([]byte, 0, DefaultRollingBufferSize),
		}

		next.ServeHTTP(wrapper, req)

		if wrapper.status >= 300 && wrapper.status < 400 {
			wrapper.forwardStatus()
			if wrapper.buf.Len() > 0 {
				w.Write(wrapper.buf.Bytes())
			}
			return
		}

		if wrapper.isSSE {
			wrapper.flushRemaining()
			return
		}

		if wrapper.buf.Len() == 0 {
			wrapper.forwardStatus()
			return
		}

		body := wrapper.buf.Bytes()
		redacted := r.detector.Redact(body)
		hadSecrets := !bytes.Equal(body, redacted)

		if hadSecrets {
			w.Header().Set("Content-Length", strconv.Itoa(len(redacted)))
		}

		wrapper.forwardStatus()
		w.Write(redacted)
	})
}