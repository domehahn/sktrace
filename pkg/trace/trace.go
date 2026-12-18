// Package trace defines the span model and a small tracer.
//
// A span has a measured duration: DurationMs is computed from StartTime and EndTime and nothing else sets it. There is no way for a
// caller to supply a duration. Spans that come from a verified skrun receipt take their times from the signed receipt; spans from
// `sktrace record` are measured by wrapping the command and are marked Unverified.
package trace

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

type SpanKind string

const (
	SpanKindInternal SpanKind = "INTERNAL"
	SpanKindTool     SpanKind = "TOOL"
	SpanKindModel    SpanKind = "MODEL"
	SpanKindSandbox  SpanKind = "SANDBOX"
)

// Span sources.
const (
	SourceReceipt = "skrun-receipt" // derived from a signature-verified skrun receipt
	SourceManual  = "record"        // measured locally by `sktrace record`; not evidence
)

type Event struct {
	Name       string            `json:"name"`
	Timestamp  time.Time         `json:"timestamp"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// Correlation are the keys that connect a span to the skill lifecycle (contract: docs/TRACE_CONTRACT.md).
type Correlation struct {
	DecisionID      string `json:"decision_id,omitempty"`
	AuthorizationID string `json:"authorization_id,omitempty"`
	RunID           string `json:"run_id,omitempty"`
	AttemptID       string `json:"attempt_id,omitempty"`
	// ArtifactDigest is the tree digest of what ran (v1 receipt.artifact_digest, v2 receipt.tree_digest).
	ArtifactDigest string `json:"artifact_digest,omitempty"`
	// PackageDigest is the admission (package archive) digest; signed in a v2 receipt, absent for v1.
	PackageDigest string `json:"package_digest,omitempty"`
	PolicyDigest  string `json:"policy_digest,omitempty"`
	Environment   string `json:"environment,omitempty"`
	Tenant        string `json:"tenant,omitempty"`
	// ReceiptDigest is sha256 over the signed receipt's canonical bytes (v1) or over the signed DSSE payload bytes (v2).
	ReceiptDigest string `json:"receipt_digest,omitempty"`
	Aborted       string `json:"aborted,omitempty"`
}

type Span struct {
	TraceID      string    `json:"trace_id"`
	SpanID       string    `json:"span_id"`
	ParentSpanID string    `json:"parent_span_id,omitempty"`
	SkillDigest  string    `json:"skill_digest,omitempty"`
	Name         string    `json:"name"`
	Kind         SpanKind  `json:"kind"`
	StartTime    time.Time `json:"start_time"`
	EndTime      time.Time `json:"end_time"`
	DurationMs   int64     `json:"duration_ms"`
	Status       string    `json:"status"` // OK, ERROR
	ErrorMessage string    `json:"error_message,omitempty"`
	// Source says where the span came from; Unverified is true for everything that is not backed by a verified receipt.
	Source     string            `json:"source"`
	Unverified bool              `json:"unverified"`
	Attributes map[string]string `json:"attributes,omitempty"`
	Events     []Event           `json:"events,omitempty"`
	Correlation
}

// GenerateID returns n random bytes as hex.
func GenerateID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// ValidTraceID: 32 lowercase hex characters, not all zero (W3C trace-context).
func ValidTraceID(s string) bool { return validHex(s, 32) }

// ValidSpanID: 16 lowercase hex characters, not all zero.
func ValidSpanID(s string) bool { return validHex(s, 16) }

func validHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	zero := true
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		default:
			return false
		}
		if c != '0' {
			zero = false
		}
	}
	return !zero
}

// ParseTraceParent parses a W3C traceparent header ("00-<trace-id>-<parent-id>-<flags>").
func ParseTraceParent(h string) (traceID, parentID string, err error) {
	var ver, flags string
	if len(h) != 55 || h[2] != '-' || h[35] != '-' || h[52] != '-' {
		return "", "", fmt.Errorf("traceparent must be 00-<32 hex>-<16 hex>-<2 hex>")
	}
	ver, traceID, parentID, flags = h[:2], h[3:35], h[36:52], h[53:]
	if ver != "00" || !ValidTraceID(traceID) || !ValidSpanID(parentID) || len(flags) != 2 {
		return "", "", fmt.Errorf("invalid traceparent")
	}
	for _, c := range flags {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", "", fmt.Errorf("invalid traceparent flags")
		}
	}
	return traceID, parentID, nil
}

type Tracer struct {
	mu     sync.Mutex
	spans  []*Span
	active map[string]*Span
	Now    func() time.Time
}

func NewTracer() *Tracer {
	return &Tracer{spans: make([]*Span, 0), active: make(map[string]*Span), Now: time.Now}
}

// StartSpan starts a locally measured span (Source "record", Unverified).
func (t *Tracer) StartSpan(traceID, parentSpanID, skillDigest, name string, kind SpanKind) *Span {
	t.mu.Lock()
	defer t.mu.Unlock()
	if traceID == "" {
		traceID = GenerateID(16)
	}
	spanID := GenerateID(8)
	s := &Span{
		TraceID: traceID, SpanID: spanID, ParentSpanID: parentSpanID, SkillDigest: skillDigest, Name: name, Kind: kind,
		StartTime: t.Now().UTC(), Status: "OK", Source: SourceManual, Unverified: true,
		Attributes: make(map[string]string), Events: make([]Event, 0),
	}
	t.active[spanID] = s
	return s
}

// EndSpan ends the span; the duration is measured from the span's own start and end times.
func (t *Tracer) EndSpan(spanID, status, errMessage string) (*Span, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.active[spanID]
	if !ok {
		return nil, fmt.Errorf("active span with ID %s not found", spanID)
	}
	delete(t.active, spanID)
	s.EndTime = t.Now().UTC()
	s.DurationMs = s.EndTime.Sub(s.StartTime).Milliseconds()
	if status != "" {
		s.Status = status
	}
	if errMessage != "" {
		s.ErrorMessage = errMessage
	}
	t.spans = append(t.spans, s)
	return s, nil
}

func (t *Tracer) Spans() []*Span {
	t.mu.Lock()
	defer t.mu.Unlock()
	res := make([]*Span, len(t.spans))
	copy(res, t.spans)
	return res
}

// MeasuredMs is the only definition of a span's duration.
func MeasuredMs(start, end time.Time) int64 { return end.Sub(start).Milliseconds() }

// Validate checks structural invariants every stored span must hold, in particular that DurationMs is the measured duration.
func (s *Span) Validate() error {
	switch {
	case !ValidTraceID(s.TraceID):
		return fmt.Errorf("trace_id must be 32 lowercase hex characters")
	case !ValidSpanID(s.SpanID):
		return fmt.Errorf("span_id must be 16 lowercase hex characters")
	case s.ParentSpanID != "" && !ValidSpanID(s.ParentSpanID):
		return fmt.Errorf("parent_span_id must be 16 lowercase hex characters")
	case s.Name == "":
		return fmt.Errorf("span name is required")
	case s.Status != "OK" && s.Status != "ERROR":
		return fmt.Errorf("status must be OK or ERROR")
	case s.EndTime.Before(s.StartTime):
		return fmt.Errorf("end_time precedes start_time")
	case s.DurationMs != MeasuredMs(s.StartTime, s.EndTime):
		return fmt.Errorf("duration_ms %d does not equal the measured duration %d (durations cannot be supplied)", s.DurationMs, MeasuredMs(s.StartTime, s.EndTime))
	case s.Source != SourceManual && s.Source != SourceReceipt:
		return fmt.Errorf("unknown span source %q", s.Source)
	case s.Source == SourceManual && !s.Unverified:
		return fmt.Errorf("a locally recorded span must be marked unverified")
	case s.Source == SourceReceipt && (s.Unverified || s.ReceiptDigest == ""):
		return fmt.Errorf("a receipt span must be verified and carry its receipt digest")
	}
	return nil
}
