package ingest_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/sktrace/internal/testkit"
	"github.com/domehahn/sktrace/pkg/ingest"
	"github.com/domehahn/sktrace/pkg/receipt"
	"github.com/domehahn/sktrace/pkg/store"
	"github.com/domehahn/sktrace/pkg/trace"
)

func TestReceiptBecomesAVerifiedSpanWithTheCorrelationKeys(t *testing.T) {
	s := testkit.NewSigner()
	sp, err := ingest.Receipt(s.SignReceipt(testkit.Receipt()), []ed25519.PublicKey{s.Pub}, ingest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if sp.DecisionID != "dec-1" || sp.AuthorizationID != "auth-1" || sp.RunID != "run-1" || sp.AttemptID != "att-1" || sp.ArtifactDigest != testkit.Digest("a") ||
		sp.PolicyDigest != testkit.Digest("b") || !store.ValidDigest(sp.ReceiptDigest) {
		t.Fatalf("correlation keys missing: %+v", sp.Correlation)
	}
	if sp.Unverified || sp.Source != trace.SourceReceipt || sp.Status != "OK" || sp.Kind != trace.SpanKindSandbox {
		t.Fatalf("%+v", sp)
	}
	// the duration is the signed time difference, nothing else
	if sp.DurationMs != 2500 || !sp.StartTime.Equal(testkit.T0.Add(time.Minute)) {
		t.Fatalf("duration %d start %s", sp.DurationMs, sp.StartTime)
	}
	if err := sp.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestDerivedIdsAreStable(t *testing.T) {
	s := testkit.NewSigner()
	a, _ := ingest.Receipt(s.SignReceipt(testkit.Receipt()), []ed25519.PublicKey{s.Pub}, ingest.Options{})
	b, _ := ingest.Receipt(s.SignReceipt(testkit.Receipt()), []ed25519.PublicKey{s.Pub}, ingest.Options{})
	if a.TraceID != b.TraceID || a.SpanID != b.SpanID {
		t.Fatal("ids must be derived, not random, so re-ingest cannot fork a trace")
	}
	r2 := testkit.Receipt()
	r2.AttemptID = "att-2"
	c, _ := ingest.Receipt(s.SignReceipt(r2), []ed25519.PublicKey{s.Pub}, ingest.Options{})
	if c.TraceID == a.TraceID || c.SpanID == a.SpanID {
		t.Fatal("another attempt must have its own trace and span")
	}
}

func TestTraceParentIsHonoured(t *testing.T) {
	s := testkit.NewSigner()
	sp, err := ingest.Receipt(s.SignReceipt(testkit.Receipt()), []ed25519.PublicKey{s.Pub}, ingest.Options{TraceParent: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"})
	if err != nil || sp.TraceID != "0af7651916cd43dd8448eb211c80319c" || sp.ParentSpanID != "b7ad6b7169203331" {
		t.Fatalf("%v %+v", err, sp)
	}
	if _, err := ingest.Receipt(s.SignReceipt(testkit.Receipt()), []ed25519.PublicKey{s.Pub}, ingest.Options{TraceParent: "garbage"}); err == nil {
		t.Fatal("bad traceparent accepted")
	}
}

func TestUnsignedAndWronglySignedReceiptsAreRefused(t *testing.T) {
	s, other := testkit.NewSigner(), testkit.NewSigner()
	keys := []ed25519.PublicKey{s.Pub}
	r := testkit.Receipt()
	unsigned, _ := jsonOf(r)
	for name, raw := range map[string][]byte{
		"unsigned":       unsigned,
		"foreign key":    other.SignReceipt(r),
		"tampered field": []byte(strings.Replace(string(s.SignReceipt(r)), `"result":"SUCCESS"`, `"result":"FAILURE"`, 1)),
		"tampered time":  []byte(strings.Replace(string(s.SignReceipt(r)), `10:01:02.5`, `10:00:02.5`, 1)),
		"not json":       []byte("nope"),
	} {
		if _, err := ingest.Receipt(raw, keys, ingest.Options{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ingest.Receipt(s.SignReceipt(r), nil, ingest.Options{}); err == nil {
		t.Error("no trusted keys accepted")
	}
}

func jsonOf(r receipt.Receipt) ([]byte, error) { return r.CanonicalBytes() }

func TestReceiptsOutsideTheCorrelationContractAreRefused(t *testing.T) {
	s := testkit.NewSigner()
	keys := []ed25519.PublicKey{s.Pub}
	for name, mut := range map[string]func(*receipt.Receipt){
		"no decision id":      func(r *receipt.Receipt) { r.DecisionID = "" },
		"no authorization id": func(r *receipt.Receipt) { r.AuthorizationID = "" },
		"no run id":           func(r *receipt.Receipt) { r.RunID = "" },
		"no attempt id":       func(r *receipt.Receipt) { r.AttemptID = "" },
		"bad artifact digest": func(r *receipt.Receipt) { r.ArtifactDigest = "sha256:short" },
		"bad policy digest":   func(r *receipt.Receipt) { r.PolicyDigest = "" },
		"other schema":        func(r *receipt.Receipt) { r.SchemaVersion = "2.0.0" },
		"finish before start": func(r *receipt.Receipt) { r.FinishedAt = r.StartedAt.Add(-time.Second) },
		"zero start":          func(r *receipt.Receipt) { r.StartedAt = time.Time{}; r.FinishedAt = time.Time{} },
	} {
		r := testkit.Receipt()
		mut(&r)
		if _, err := ingest.Receipt(s.SignReceipt(r), keys, ingest.Options{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestOutcomeMapping(t *testing.T) {
	s := testkit.NewSigner()
	keys := []ed25519.PublicKey{s.Pub}
	for name, mut := range map[string]func(*receipt.Receipt){
		"failure result": func(r *receipt.Receipt) { r.Result = "FAILURE" },
		"exit code":      func(r *receipt.Receipt) { r.ExitCode = 3 },
		"timeout":        func(r *receipt.Receipt) { r.TimedOut = true },
		"aborted":        func(r *receipt.Receipt) { r.Aborted = "revoked" },
		"error text":     func(r *receipt.Receipt) { r.Error = "boom" },
	} {
		r := testkit.Receipt()
		mut(&r)
		sp, err := ingest.Receipt(s.SignReceipt(r), keys, ingest.Options{})
		if err != nil || sp.Status != "ERROR" {
			t.Errorf("%s: %v %v", name, err, sp)
		}
	}
	r := testkit.Receipt()
	r.Aborted = "revoked"
	sp, _ := ingest.Receipt(s.SignReceipt(r), keys, ingest.Options{})
	if sp.Aborted != "revoked" || len(sp.Events) != 1 || sp.Events[0].Name != "aborted" {
		t.Fatalf("%+v", sp)
	}
}

func TestNoContentIsCopiedFromTheReceipt(t *testing.T) {
	s := testkit.NewSigner()
	r := testkit.Receipt()
	r.Stdout = "PROMPT: you are a helpful agent with secret sk-" + strings.Repeat("a", 30)
	r.Stderr = "stderr-content-marker"
	r.Error = "error-text-marker"
	r.DeniedActions = []receipt.DeniedAction{{Type: "network", Value: "internal.corp.example/path?token=abc", Reason: "reason-marker"}}
	sp, err := ingest.Receipt(s.SignReceipt(r), []ed25519.PublicKey{s.Pub}, ingest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	dump := toString(sp)
	for _, forbidden := range []string{"PROMPT", "sk-", "stderr-content-marker", "error-text-marker", "internal.corp.example", "reason-marker", "token=abc"} {
		if strings.Contains(dump, forbidden) {
			t.Errorf("span carries %q", forbidden)
		}
	}
	if len(sp.Events) != 1 || sp.Attributes["denied_actions"] != "1" {
		t.Fatalf("%+v", sp.Events)
	}
	// the span passes the store's redaction
	st, _ := store.Open(t.TempDir() + "/t.jsonl")
	if err := st.AppendSpan(sp); err != nil {
		t.Fatal(err)
	}
}

func TestGoldenSkrunReceiptIngests(t *testing.T) {
	raw, err := os.ReadFile("../receipt/testdata/skrun-receipt.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := hex.DecodeString("79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664")
	sp, err := ingest.Receipt(raw, []ed25519.PublicKey{pub}, ingest.Options{})
	if err != nil || sp.RunID != "run-golden" || sp.DurationMs != 2500 {
		t.Fatalf("%v %+v", err, sp)
	}
}

func toString(sp *trace.Span) string {
	var b strings.Builder
	b.WriteString(sp.Name + sp.ErrorMessage + sp.Aborted)
	for k, v := range sp.Attributes {
		b.WriteString(k + "=" + v + ";")
	}
	for _, e := range sp.Events {
		b.WriteString(e.Name)
		for k, v := range e.Attributes {
			b.WriteString(k + "=" + v + ";")
		}
	}
	return b.String()
}
