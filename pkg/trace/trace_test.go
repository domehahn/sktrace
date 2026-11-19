package trace_test

import (
	"testing"
	"time"

	"github.com/domehahn/sktrace/pkg/trace"
)

func TestTracer(t *testing.T) {
	tracer := trace.NewTracer()
	span := tracer.StartSpan("", "", "sha256:abcd1234", "test_execution", trace.SpanKindTool)
	if span.TraceID == "" || span.SpanID == "" {
		t.Fatalf("expected non-empty trace and span IDs")
	}

	time.Sleep(10 * time.Millisecond)
	ended, err := tracer.EndSpan(span.SpanID, "OK", "")
	if err != nil {
		t.Fatalf("unexpected error ending span: %v", err)
	}
	if ended.DurationMs < 10 {
		t.Errorf("expected duration >= 10ms, got %d", ended.DurationMs)
	}

	spans := tracer.Spans()
	if len(spans) != 1 {
		t.Errorf("expected 1 span, got %d", len(spans))
	}
}
