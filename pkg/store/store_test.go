package store_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domehahn/sktrace/internal/testkit"
	"github.com/domehahn/sktrace/pkg/store"
	"github.com/domehahn/sktrace/pkg/trace"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func span(id string, recv string) *trace.Span {
	sp := &trace.Span{TraceID: strings.Repeat("1", 32), SpanID: strings.Repeat(id, 16), Name: "x", Kind: trace.SpanKindTool, StartTime: t0, EndTime: t0.Add(time.Second),
		DurationMs: 1000, Status: "OK", Source: trace.SourceManual, Unverified: true}
	if recv != "" {
		sp.Source, sp.Unverified, sp.ReceiptDigest = trace.SourceReceipt, false, recv
	}
	return sp
}

func open(t *testing.T) (*store.Store, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sub", "t.jsonl")
	s, err := store.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	return s, p
}

func fill(t *testing.T, s *store.Store, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := s.AppendSpan(span(string(rune('a'+i)), "")); err != nil {
			t.Fatal(err)
		}
	}
}

func rewrite(t *testing.T, p string, f func(string) string) {
	t.Helper()
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(f(string(b))), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAppendPersistsAndFilesArePrivate(t *testing.T) {
	s, p := open(t)
	fill(t, s, 3)
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Dir(p)); fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", fi.Mode().Perm())
	}
	s2, err := store.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := s2.Head(); n != 3 || len(s2.Spans(store.Filter{})) != 3 {
		t.Fatal("not persisted")
	}
	if n, head, err := store.Verify(p); err != nil || n != 3 || head == store.Genesis {
		t.Fatalf("%d %s %v", n, head, err)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	for name, mut := range map[string]func(string) string{
		"edit a value":     func(s string) string { return strings.Replace(s, `"status":"OK"`, `"status":"ERROR"`, 1) },
		"edit duration":    func(s string) string { return strings.Replace(s, `"duration_ms":1000`, `"duration_ms":5`, 1) },
		"delete first":     func(s string) string { return s[strings.Index(s, "\n")+1:] },
		"delete middle":    func(s string) string { l := strings.SplitAfter(s, "\n"); return l[0] + l[2] + l[3] },
		"reorder":          func(s string) string { l := strings.SplitAfter(s, "\n"); return l[1] + l[0] + l[2] + l[3] },
		"duplicate line":   func(s string) string { l := strings.SplitAfter(s, "\n"); return l[0] + l[1] + l[1] + l[2] + l[3] },
		"no final newline": func(s string) string { return strings.TrimSuffix(s, "\n") },
		"garbage line":     func(s string) string { return s + "not json\n" },
		"forged line": func(s string) string {
			l := strings.SplitAfter(s, "\n")
			return l[0] + l[1] + l[2] + strings.Replace(l[0], `"seq":1`, `"seq":4`, 1)
		},
	} {
		s, p := open(t)
		fill(t, s, 3)
		rewrite(t, p, mut)
		if _, _, err := store.Verify(p); err == nil {
			t.Errorf("%s: Verify accepted it", name)
		}
		if _, err := store.Open(p); err == nil {
			t.Errorf("%s: Open accepted it", name)
		}
	}
}

func TestAppendOnATamperedFileIsRefused(t *testing.T) {
	s, p := open(t)
	fill(t, s, 2)
	rewrite(t, p, func(s string) string { return strings.Replace(s, `"status":"OK"`, `"status":"ERROR"`, 1) })
	if err := s.AppendSpan(span("z", "")); err == nil {
		t.Fatal("a tampered chain was extended")
	}
}

func TestTailTruncationNeedsAPinnedHead(t *testing.T) {
	s, p := open(t)
	fill(t, s, 3)
	n, head := s.Head()
	rewrite(t, p, func(s string) string { l := strings.SplitAfter(s, "\n"); return l[0] + l[1] })
	if _, _, err := store.Verify(p); err != nil {
		t.Fatal("a truncated chain is self-consistent")
	}
	if err := store.VerifyHead(p, n, head); err == nil {
		t.Fatal("truncation not detected against the pinned head")
	}
}

func TestVerifyHeadAcceptsTheTrueHead(t *testing.T) {
	s, p := open(t)
	fill(t, s, 2)
	n, head := s.Head()
	if err := store.VerifyHead(p, n, head); err != nil {
		t.Fatal(err)
	}
}

func TestStoreRefusesLooseFileMode(t *testing.T) {
	s, p := open(t)
	fill(t, s, 1)
	_ = os.Chmod(p, 0o644)
	if _, err := store.Open(p); err == nil {
		t.Fatal("group/world readable store accepted")
	}
}

func TestSpansThatAreNotMeasuredOrAreRedactableAreRefused(t *testing.T) {
	s, p := open(t)
	bad := span("a", "")
	bad.DurationMs = 9999
	if err := s.AppendSpan(bad); err == nil {
		t.Error("supplied duration stored")
	}
	for name, mut := range map[string]func(*trace.Span){
		"prompt attribute":    func(sp *trace.Span) { sp.Attributes = map[string]string{"prompt": "hi"} },
		"token value":         func(sp *trace.Span) { sp.Attributes = map[string]string{"note": "skv_" + strings.Repeat("a", 64)} },
		"credential in name":  func(sp *trace.Span) { sp.Name = "run ghp_" + strings.Repeat("A", 36) },
		"credential in error": func(sp *trace.Span) { sp.ErrorMessage = "failed with sk-" + strings.Repeat("a", 30) },
		"credential in event": func(sp *trace.Span) {
			sp.Events = []trace.Event{{Name: "x", Attributes: map[string]string{"stdout": "x"}}}
		},
		"credential in abort": func(sp *trace.Span) { sp.Aborted = "Bearer " + strings.Repeat("a", 30) },
	} {
		sp := span("b", "")
		mut(sp)
		if err := s.AppendSpan(sp); err == nil {
			t.Errorf("%s stored", name)
		}
	}
	if n, _ := s.Head(); n != 0 {
		t.Fatalf("%d refused spans leaked into the chain", n)
	}
	if b, _ := os.ReadFile(p); len(b) != 0 {
		t.Fatal("file not empty")
	}
}

func TestDuplicatesAndConflicts(t *testing.T) {
	s, _ := open(t)
	if err := s.AppendSpan(span("a", testkit.Digest("1"))); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendSpan(span("b", testkit.Digest("1"))); !errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("same receipt twice: %v", err)
	}
	if err := s.AppendSpan(span("a", testkit.Digest("2"))); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("span id reuse: %v", err)
	}
	l := &store.Link{Type: store.LinkAuthorization, DecisionID: "d", AuthorizationID: "a1", RunID: "r", ArtifactDigest: testkit.Digest("a"), IssuedAt: "x", SignerKeyID: "k", PayloadDigest: testkit.Digest("1")}
	if err := s.AppendLink(l); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendLink(l); !errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("same link twice: %v", err)
	}
	l2 := *l
	l2.PayloadDigest = testkit.Digest("2")
	if err := s.AppendLink(&l2); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a different authorization with the same id must be a conflict: %v", err)
	}
}

func TestLinkValidation(t *testing.T) {
	s, _ := open(t)
	ok := store.Link{Type: store.LinkAuthorization, DecisionID: "d", AuthorizationID: "a", RunID: "r", ArtifactDigest: testkit.Digest("a"), SignerKeyID: "k", PayloadDigest: testkit.Digest("1")}
	for name, mut := range map[string]func(*store.Link){
		"type":         func(l *store.Link) { l.Type = "x" },
		"no decision":  func(l *store.Link) { l.DecisionID = "" },
		"bad artifact": func(l *store.Link) { l.ArtifactDigest = "sha256:x" },
		"bad payload":  func(l *store.Link) { l.PayloadDigest = "" },
		"no signer":    func(l *store.Link) { l.SignerKeyID = "" },
		"no authz id":  func(l *store.Link) { l.AuthorizationID = "" },
		"no run":       func(l *store.Link) { l.RunID = "" },
	} {
		l := ok
		mut(&l)
		if err := s.AppendLink(&l); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := s.AppendLink(nil); err == nil {
		t.Error("nil")
	}
	if err := s.AppendSpan(nil); err == nil {
		t.Error("nil span")
	}
}

func TestConcurrentWritersInOneProcessAndAcrossStoreInstances(t *testing.T) {
	_, p := open(t)
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		s, err := store.Open(p) // four independent instances stand in for four processes
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 5; i++ {
			wg.Add(1)
			go func(w, i int) {
				defer wg.Done()
				sp := span("a", "")
				sp.SpanID = trace.GenerateID(8)
				if err := s.AppendSpan(sp); err != nil {
					t.Error(err)
				}
			}(w, i)
		}
	}
	wg.Wait()
	if n, _, err := store.Verify(p); err != nil || n != 20 {
		t.Fatalf("%d %v", n, err)
	}
}

func TestFilterAndPackageDigestResolution(t *testing.T) {
	s, _ := open(t)
	a := span("a", testkit.Digest("1"))
	a.SkillDigest, a.ArtifactDigest, a.RunID, a.AttemptID, a.AuthorizationID, a.DecisionID = testkit.Digest("a"), testkit.Digest("a"), "r1", "t1", "au1", "d1"
	b := span("b", testkit.Digest("2"))
	b.SkillDigest, b.ArtifactDigest, b.RunID, b.AttemptID = testkit.Digest("c"), testkit.Digest("c"), "r2", "t1"
	_ = s.AppendSpan(a)
	_ = s.AppendSpan(b)
	_ = s.AppendLink(&store.Link{Type: store.LinkDecision, DecisionID: "d1", ArtifactDigest: testkit.Digest("a"), PackageDigest: testkit.Digest("d"), SignerKeyID: "k", PayloadDigest: testkit.Digest("9")})
	cases := map[store.Filter]int{
		{}:                                   2,
		{SkillDigest: testkit.Digest("a")}:   1,
		{RunID: "r2"}:                        1,
		{AttemptID: "t1"}:                    2,
		{AuthorizationID: "au1"}:             1,
		{DecisionID: "d1"}:                   1,
		{PackageDigest: testkit.Digest("d")}: 1,
		{PackageDigest: testkit.Digest("e")}: 0,
		{RunID: "r1", AttemptID: "nope"}:     0,
	}
	for f, want := range cases {
		if got := len(s.Spans(f)); got != want {
			t.Errorf("%+v: %d, want %d", f, got, want)
		}
	}
	if len(s.Links(store.LinkDecision)) != 1 || len(s.Links("")) != 1 || len(s.Links(store.LinkAuthorization)) != 0 {
		t.Error("links")
	}
}

func TestOpenRefusesEmptyPathAndReloadSeesOtherWriters(t *testing.T) {
	if _, err := store.Open(""); err == nil {
		t.Fatal("empty path")
	}
	s1, p := open(t)
	s2, _ := store.Open(p)
	fill(t, s2, 2)
	if n, _ := s1.Head(); n != 0 {
		t.Fatal("stale head expected before reload")
	}
	if err := s1.Reload(); err != nil {
		t.Fatal(err)
	}
	if n, _ := s1.Head(); n != 2 {
		t.Fatal("reload")
	}
}

func TestValidDigest(t *testing.T) {
	if !store.ValidDigest(testkit.Digest("a")) {
		t.Fatal()
	}
	for _, b := range []string{"", "sha256:", testkit.Digest("A"), "md5:" + strings.Repeat("a", 64)} {
		if store.ValidDigest(b) {
			t.Errorf("%q", b)
		}
	}
}
