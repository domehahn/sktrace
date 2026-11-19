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

type Event struct {
	Name      string            `json:"name"`
	Timestamp time.Time         `json:"timestamp"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

type Span struct {
	TraceID      string            `json:"trace_id"`
	SpanID       string            `json:"span_id"`
	ParentSpanID string            `json:"parent_span_id,omitempty"`
	SkillDigest  string            `json:"skill_digest,omitempty"`
	Name         string            `json:"name"`
	Kind         SpanKind          `json:"kind"`
	StartTime    time.Time         `json:"start_time"`
	EndTime      time.Time         `json:"end_time"`
	DurationMs   int64             `json:"duration_ms"`
	Status       string            `json:"status"` // OK, ERROR
	ErrorMessage string            `json:"error_message,omitempty"`
	Attributes   map[string]string `json:"attributes,omitempty"`
	Events       []Event           `json:"events,omitempty"`
}

func GenerateID(bytesLen int) string {
	b := make([]byte, bytesLen)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type Tracer struct {
	mu     sync.Mutex
	spans  []*Span
	active map[string]*Span
}

func NewTracer() *Tracer {
	return &Tracer{
		spans:  make([]*Span, 0),
		active: make(map[string]*Span),
	}
}

func (t *Tracer) StartSpan(traceID, parentSpanID, skillDigest, name string, kind SpanKind) *Span {
	t.mu.Lock()
	defer t.mu.Unlock()

	if traceID == "" {
		traceID = GenerateID(16)
	}
	spanID := GenerateID(8)

	s := &Span{
		TraceID:      traceID,
		SpanID:       spanID,
		ParentSpanID: parentSpanID,
		SkillDigest:  skillDigest,
		Name:         name,
		Kind:         kind,
		StartTime:    time.Now().UTC(),
		Status:       "OK",
		Attributes:   make(map[string]string),
		Events:       make([]Event, 0),
	}
	t.active[spanID] = s
	return s
}

func (t *Tracer) EndSpan(spanID, status, errMessage string) (*Span, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	s, ok := t.active[spanID]
	if !ok {
		return nil, fmt.Errorf("active span with ID %s not found", spanID)
	}
	delete(t.active, spanID)

	s.EndTime = time.Now().UTC()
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
