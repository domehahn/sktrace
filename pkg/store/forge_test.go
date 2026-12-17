package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/sktrace/pkg/trace"
)

// A writer who can recompute SHA-256 can make every hash right. seq and prev_hash are what pin a record to its place, so a record
// with a correct hash but a wrong position must still be refused.
func forged(t *testing.T, mut func(prev Entry, e *Entry)) string {
	t.Helper()
	sp := func(id string) *trace.Span {
		t0 := time.Unix(1, 0).UTC()
		return &trace.Span{TraceID: strings.Repeat("1", 32), SpanID: strings.Repeat(id, 16), Name: "x", Kind: trace.SpanKindTool, StartTime: t0, EndTime: t0, Status: "OK", Source: trace.SourceManual, Unverified: true}
	}
	e1 := Entry{Seq: 1, RecordedAt: time.Unix(1, 0).UTC(), Kind: KindSpan, Span: sp("a"), PrevHash: Genesis}
	e1.Hash = hashOf(e1)
	e2 := Entry{Seq: 2, RecordedAt: time.Unix(2, 0).UTC(), Kind: KindSpan, Span: sp("b"), PrevHash: e1.Hash}
	mut(e1, &e2)
	e2.Hash = hashOf(e2)
	var b []byte
	for _, e := range []Entry{e1, e2} {
		l, _ := json.Marshal(e)
		b = append(b, append(l, '\n')...)
	}
	p := filepath.Join(t.TempDir(), "t.jsonl")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestForgedPositionIsRejectedEvenWithValidHashes(t *testing.T) {
	if _, _, err := Verify(forged(t, func(Entry, *Entry) {})); err != nil {
		t.Fatalf("control: a correctly chained log must verify: %v", err)
	}
	if _, _, err := Verify(forged(t, func(_ Entry, e *Entry) { e.PrevHash = Genesis })); err == nil {
		t.Error("record that does not point at its predecessor accepted")
	}
	if _, _, err := Verify(forged(t, func(_ Entry, e *Entry) { e.Seq = 5 })); err == nil {
		t.Error("sequence gap accepted")
	}
	if _, _, err := Verify(forged(t, func(_ Entry, e *Entry) { e.Kind = KindLink })); err == nil {
		t.Error("kind/body mismatch accepted")
	}
}

func TestHashCoversEveryField(t *testing.T) {
	sp := &trace.Span{Name: "x"}
	base := Entry{Seq: 1, RecordedAt: time.Unix(1, 0).UTC(), Kind: KindSpan, Span: sp, PrevHash: Genesis}
	h := hashOf(base)
	for name, mut := range map[string]func(*Entry){
		"seq":  func(e *Entry) { e.Seq++ },
		"time": func(e *Entry) { e.RecordedAt = e.RecordedAt.Add(time.Second) },
		"kind": func(e *Entry) { e.Kind = KindLink },
		"body": func(e *Entry) { c := *e.Span; c.Name = "y"; e.Span = &c },
		"prev": func(e *Entry) { e.PrevHash = "other" },
	} {
		e := base
		mut(&e)
		if hashOf(e) == h {
			t.Errorf("hash does not cover %s", name)
		}
	}
}
