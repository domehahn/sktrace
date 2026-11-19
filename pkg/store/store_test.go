package store_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/domehahn/sktrace/pkg/store"
	"github.com/domehahn/sktrace/pkg/trace"
)

func TestStore(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "sktrace_test")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	dbPath := filepath.Join(tmpDir, "traces.jsonl")
	s, err := store.NewStore(dbPath)
	if err != nil {
		t.Fatalf("failed to create store: %v", err)
	}

	span := &trace.Span{
		TraceID:     "t1",
		SpanID:      "s1",
		SkillDigest: "sha256:1111",
		Name:        "eval_run",
		Kind:        trace.SpanKindModel,
		StartTime:   time.Now().UTC(),
		EndTime:     time.Now().UTC(),
		Status:      "OK",
	}

	if err := s.Save(span); err != nil {
		t.Fatalf("failed to save span: %v", err)
	}

	list := s.List("sha256:1111")
	if len(list) != 1 {
		t.Fatalf("expected 1 span, got %d", len(list))
	}
}
