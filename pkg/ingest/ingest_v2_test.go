package ingest_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/sktrace/internal/testkit"
	"github.com/domehahn/sktrace/pkg/ingest"
	"github.com/domehahn/sktrace/pkg/receipt"
	"github.com/domehahn/sktrace/pkg/store"
	"github.com/domehahn/sktrace/pkg/trace"
)

func TestV2ReceiptBecomesASpanInItsSignedTrace(t *testing.T) {
	s := testkit.NewSigner()
	doc := s.SignReceiptV2(s.ReceiptV2())
	sp, err := ingest.AnyReceipt(doc, []receipt.VerifyKey{s.VerifyKey()}, ingest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := sp.Correlation
	if c.DecisionID != "dec-1" || c.AuthorizationID != "auth-1" || c.RunID != "run-1" || c.AttemptID != testkit.AttemptID || c.ArtifactDigest != testkit.Digest("a") ||
		c.PackageDigest != testkit.Digest("d") || c.Environment != "prod" || c.Tenant != "default" || c.PolicyDigest != testkit.Digest("b") || !store.ValidDigest(c.ReceiptDigest) {
		t.Fatalf("%+v", c)
	}
	if sp.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || sp.ParentSpanID != "00f067aa0ba902b7" {
		t.Fatalf("span not joined to the signed trace_parent: %s %s", sp.TraceID, sp.ParentSpanID)
	}
	if sp.DurationMs != 2500 || sp.Status != "OK" || sp.Unverified || sp.Attributes["receipt.schema"] != receipt.SchemaVersionV2 || sp.Attributes["receipt.key_id"] != s.KeyID() {
		t.Fatalf("%+v", sp)
	}
	fs := sha256.Sum256(doc)
	if sp.Attributes["receipt.file_digest"] != "sha256:"+hex.EncodeToString(fs[:]) {
		t.Fatal("file digest (the value skrun reports to skgate complete) missing")
	}
	if err := sp.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "t.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AppendSpan(sp); err != nil {
		t.Fatalf("v2 span refused by the store: %v", err)
	}
	// same receipt, same identity
	again, _ := ingest.AnyReceipt(doc, []receipt.VerifyKey{s.VerifyKey()}, ingest.Options{})
	if err := st.AppendSpan(again); err == nil {
		t.Fatal("duplicate v2 receipt stored")
	}
	// the caller may repeat the signed traceparent, never replace it
	if _, err := ingest.ReceiptV2(doc, []receipt.VerifyKey{s.VerifyKey()}, ingest.Options{TraceParent: testkit.TraceParent}); err != nil {
		t.Fatal(err)
	}
	if _, err := ingest.ReceiptV2(doc, []receipt.VerifyKey{s.VerifyKey()}, ingest.Options{TraceParent: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"}); err == nil {
		t.Fatal("caller replaced the signed trace_parent")
	}
}

func TestV2SkillspecExampleIngests(t *testing.T) {
	doc, err := os.ReadFile("../receipt/testdata/skillspec/skrun-receipt-v2.dsse.json")
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("skillspec example receipt key - NOT A SECRET, NEVER TRUST"))
	k := testkit.SignerFromSeed(seed[:])
	sp, err := ingest.AnyReceipt(doc, []receipt.VerifyKey{{KeyID: "skrun-receipt-example-2026", Public: k.Pub}}, ingest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if sp.Status != "ERROR" || sp.Aborted != receipt.AbortRevoked || len(sp.Events) != 1 || sp.Events[0].Name != "aborted" ||
		!sp.Events[0].Timestamp.Equal(time.Date(2026, 12, 18, 10, 15, 2, 200e6, time.UTC)) || sp.DurationMs != 2250 {
		t.Fatalf("%+v", sp)
	}
	if err := sp.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestV2IngestRefusals(t *testing.T) {
	s := testkit.NewSigner()
	keys := []receipt.VerifyKey{s.VerifyKey()}
	for name, f := range map[string]func(*receipt.ReceiptV2){
		"evaluation mode": func(r *receipt.ReceiptV2) {
			// a schema-valid evaluation receipt that still names an authorization: only the mode refuses it
			r.Mode, r.EvaluationAuthorizationID, r.EvaluationAuthorizationDigest = receipt.ModeEvaluation, "eval-1", testkit.Digest("c")
		},
		"no run id":             func(r *receipt.ReceiptV2) { r.RunID = "" },
		"no attempt id":         func(r *receipt.ReceiptV2) { r.AttemptID = "" },
		"finished before start": func(r *receipt.ReceiptV2) { r.StartedAt, r.FinishedAt = r.FinishedAt, r.StartedAt },
	} {
		r := s.ReceiptV2()
		f(&r)
		if _, err := ingest.AnyReceipt(s.SignReceiptV2(r), keys, ingest.Options{}); err == nil {
			t.Errorf("%s: ingested", name)
		}
	}
	// v2 verification is reached through AnyReceipt: a wrong key, two signatures and a keyid mismatch are refused there too
	other := testkit.NewSigner()
	if _, err := ingest.AnyReceipt(s.SignReceiptV2(s.ReceiptV2()), []receipt.VerifyKey{other.VerifyKey()}, ingest.Options{}); err == nil {
		t.Error("untrusted key")
	}
	doc := string(s.SignReceiptV2(s.ReceiptV2()))
	i := strings.Index(doc, `"signatures":[`) + len(`"signatures":[`)
	j := strings.LastIndex(doc, `]`)
	two := doc[:i] + doc[i:j] + "," + doc[i:j] + doc[j:]
	if _, err := ingest.AnyReceipt([]byte(two), keys, ingest.Options{}); err == nil {
		t.Error("two signatures")
	}
}

func TestV1StillIngestsThroughAnyReceiptAndHonoursTheCutover(t *testing.T) {
	s := testkit.NewSigner()
	v1 := s.SignReceipt(testkit.Receipt())
	sp, err := ingest.AnyReceipt(v1, []receipt.VerifyKey{s.VerifyKey()}, ingest.Options{})
	if err != nil || sp.Attributes["receipt.schema"] != receipt.SchemaVersion {
		t.Fatalf("%v", err)
	}
	if _, err := ingest.AnyReceipt(v1, []receipt.VerifyKey{s.VerifyKey()}, ingest.Options{V1NotAfter: testkit.T0}); err == nil {
		t.Fatal("v1 receipt after the cut-over ingested")
	}
	if _, err := ingest.AnyReceipt(v1, []receipt.VerifyKey{s.VerifyKey()}, ingest.Options{V1NotAfter: testkit.T0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// a revoked key does not vouch for a v1 receipt either
	k := s.VerifyKey()
	k.Revoked = true
	if _, err := ingest.AnyReceipt(v1, []receipt.VerifyKey{k}, ingest.Options{}); err == nil {
		t.Fatal("v1 receipt verified under a revoked key")
	}
	_ = trace.SourceReceipt
}
