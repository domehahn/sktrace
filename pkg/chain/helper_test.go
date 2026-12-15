package chain_test

import (
	"github.com/domehahn/sktrace/pkg/trace"
)

func trace_new() *trace.Span {
	t := trace.NewTracer()
	s := t.StartSpan("", "", "", "manual", trace.SpanKindTool)
	e, _ := t.EndSpan(s.SpanID, "OK", "")
	return e
}
