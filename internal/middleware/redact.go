package middleware

import (
	"bytes"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// RedactionMiddleware wraps HTTP handlers to scan response bodies for secrets
// and replace any detected secrets with [REDACTED:<pattern_name>] markers.
// It supports both regular (JSON) responses and SSE (text/event-stream) streaming
// responses, processing SSE events individually to avoid buffering the entire stream.
type RedactionMiddleware struct {
	detector *SecretDetector
}

// NewRedactionMiddleware creates a RedactionMiddleware with a fresh
// SecretDetector pre-loaded with all 26 detection patterns.
func NewRedactionMiddleware() *RedactionMiddleware {
	return &RedactionMiddleware{
		detector: NewSecretDetector(),
	}
}

// redactResponseWriter wraps http.ResponseWriter to intercept the response body.
// For non-SSE responses, it buffers the entire body, then redacts it after the
// handler returns. For SSE responses, it processes events individually as they
// arrive, redacting and flushing each complete event immediately.
type redactResponseWriter struct {
	http.ResponseWriter
	buf             *bytes.Buffer
	status          int
	wroteHeader     bool // handler called WriteHeader (or implicit via Write)
	forwardedHeader bool // real ResponseWriter has received the status line
	isSSE           bool
	detector        *SecretDetector
}

// WriteHeader captures the status code. For SSE responses, it forwards
// the status line to the real ResponseWriter immediately (streaming).
// For non-SSE responses, the status is held until the body has been
// redacted and is ready to be sent.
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

// Write intercepts writes to the response. For SSE streams, data is buffered
// until a complete event (terminated by \n\n) is available, then redacted and
// flushed. For non-SSE responses, data is accumulated until the handler returns.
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

// processSSEEvents scans the internal buffer for complete SSE events
// (delimited by double-newline \n\n), redacts each event, writes it to
// the real ResponseWriter, and flushes. Partial events remain in the buffer.
func (w *redactResponseWriter) processSSEEvents() {
	for {
		data := w.buf.Bytes()
		idx := bytes.Index(data, []byte("\n\n"))
		if idx == -1 {
			return
		}
		// Extract one complete event including the \n\n delimiter.
		end := idx + 2
		event := make([]byte, end)
		copy(event, data[:end])

		// Advance the buffer past this event (discard processed bytes).
		w.buf.Next(end)

		redacted := w.detector.Redact(event)
		w.ResponseWriter.Write(redacted)
		if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
			flusher.Flush()
		}
	}
}

// flushRemaining redacts and writes any partial content left in the buffer.
// Called after the handler returns in SSE mode to flush trailing data that
// doesn't end with \n\n.
func (w *redactResponseWriter) flushRemaining() {
	if w.buf.Len() == 0 {
		return
	}
	redacted := w.detector.Redact(w.buf.Bytes())
	w.ResponseWriter.Write(redacted)
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// forwardStatus sends the captured status code to the real ResponseWriter
// if it hasn't been forwarded yet.
func (w *redactResponseWriter) forwardStatus() {
	if !w.forwardedHeader {
		w.ResponseWriter.WriteHeader(w.status)
		w.forwardedHeader = true
	}
}

// RedactResponses is the middleware entry point. It wraps the next handler
// with response body redaction:
//
//   - 3xx redirects pass through without buffering or redaction.
//   - SSE (text/event-stream) responses are processed event-by-event:
//     each event is redacted and flushed immediately.
//   - All other responses are fully buffered, redacted, and sent with an
//     updated Content-Length header.
//   - Responses with no detected secrets are passed through unchanged.
func (r *RedactionMiddleware) RedactResponses(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		wrapper := &redactResponseWriter{
			ResponseWriter: w,
			buf:            &bytes.Buffer{},
			status:         http.StatusOK,
			detector:       r.detector,
		}

		next.ServeHTTP(wrapper, req)

		// 3xx redirects — pass through, no body redaction needed.
		if wrapper.status >= 300 && wrapper.status < 400 {
			wrapper.forwardStatus()
			// Write any buffered body (e.g., redirect page) as-is.
			if wrapper.buf.Len() > 0 {
				w.Write(wrapper.buf.Bytes())
			}
			return
		}

		// SSE — remaining partial event already flushed; just flush any leftover.
		if wrapper.isSSE {
			wrapper.flushRemaining()
			return
		}

		// Non-SSE response: empty body → forward status only.
		if wrapper.buf.Len() == 0 {
			wrapper.forwardStatus()
			return
		}

		body := wrapper.buf.Bytes()
		redacted := r.detector.Redact(body)
		hadSecrets := !bytes.Equal(body, redacted)

		if hadSecrets {
			// Update to the redacted length.
			w.Header().Set("Content-Length", strconv.Itoa(len(redacted)))
			// Count the number of redacted findings for logging.
			count := bytes.Count(redacted, []byte("[REDACTED:"))
			fmt.Printf("response redacted %d findings\n", count)
		}

		wrapper.forwardStatus()
		w.Write(redacted)
	})
}
