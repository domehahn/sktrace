package trace_test

import (
	"strings"
	"testing"
	"time"

	"github.com/domehahn/sktrace/pkg/trace"
)

func TestTracerMeasuresDuration(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tr := trace.NewTracer()
	tr.Now = func() time.Time { return now }
	span := tr.StartSpan("", "", "sha256:"+strings.Repeat("a", 64), "test_execution", trace.SpanKindTool)
	if !trace.ValidTraceID(span.TraceID) || !trace.ValidSpanID(span.SpanID) {
		t.Fatal("ids")
	}
	now = now.Add(1234 * time.Millisecond)
	ended, err := tr.EndSpan(span.SpanID, "OK", "")
	if err != nil || ended.DurationMs != 1234 {
		t.Fatalf("%+v %v", ended, err)
	}
	if !ended.Unverified || ended.Source != trace.SourceManual {
		t.Fatal("a locally measured span must be marked unverified")
	}
	if err := ended.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(tr.Spans()) != 1 {
		t.Fatal("spans")
	}
	if _, err := tr.EndSpan(span.SpanID, "OK", ""); err == nil {
		t.Fatal("a span can only end once")
	}
}

func TestValidateRejectsSuppliedDurations(t *testing.T) {
	tr := trace.NewTracer()
	s := tr.StartSpan("", "", "", "x", trace.SpanKindTool)
	e, _ := tr.EndSpan(s.SpanID, "OK", "")
	e.DurationMs += 5000 // what `record --duration` used to do
	if err := e.Validate(); err == nil || !strings.Contains(err.Error(), "measured") {
		t.Fatalf("overwritten duration accepted: %v", err)
	}
}

func TestValidateInvariants(t *testing.T) {
	base := func() trace.Span {
		tr := trace.NewTracer()
		s := tr.StartSpan("", "", "", "x", trace.SpanKindTool)
		e, _ := tr.EndSpan(s.SpanID, "OK", "")
		return *e
	}
	for name, mut := range map[string]func(*trace.Span){
		"bad trace id":                func(s *trace.Span) { s.TraceID = "abc" },
		"zero trace id":               func(s *trace.Span) { s.TraceID = strings.Repeat("0", 32) },
		"upper case span id":          func(s *trace.Span) { s.SpanID = strings.Repeat("A", 16) },
		"bad parent":                  func(s *trace.Span) { s.ParentSpanID = "x" },
		"no name":                     func(s *trace.Span) { s.Name = "" },
		"bad status":                  func(s *trace.Span) { s.Status = "MAYBE" },
		"end before start":            func(s *trace.Span) { s.EndTime = s.StartTime.Add(-time.Second) },
		"unknown source":              func(s *trace.Span) { s.Source = "other" },
		"manual but verified":         func(s *trace.Span) { s.Unverified = false },
		"receipt span without digest": func(s *trace.Span) { s.Source = trace.SourceReceipt; s.Unverified = false },
		"receipt span unverified":     func(s *trace.Span) { s.Source = trace.SourceReceipt; s.ReceiptDigest = "sha256:x" },
	} {
		s := base()
		mut(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestTraceParent(t *testing.T) {
	tid, pid, err := trace.ParseTraceParent("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	if err != nil || tid != "0af7651916cd43dd8448eb211c80319c" || pid != "b7ad6b7169203331" {
		t.Fatalf("%v", err)
	}
	for _, bad := range []string{"", "01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01", "00-00000000000000000000000000000000-b7ad6b7169203331-01",
		"00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01", "00-0AF7651916CD43DD8448EB211C80319C-b7ad6b7169203331-01",
		"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-zz", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331", "00_0af7651916cd43dd8448eb211c80319c_b7ad6b7169203331_01"} {
		if _, _, err := trace.ParseTraceParent(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
