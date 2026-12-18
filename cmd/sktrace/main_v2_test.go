package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"

	"github.com/domehahn/sktrace/internal/testkit"
	"github.com/domehahn/sktrace/pkg/gateenv"
	"github.com/domehahn/sktrace/pkg/receipt"
)

func keySet(t *testing.T, path string, ss ...*testkit.Signer) string {
	t.Helper()
	var keys []map[string]any
	for _, s := range ss {
		keys = append(keys, map[string]any{"key_id": s.KeyID(), "public_key_hex": s.PubHex(), "not_before": "2026-01-01T00:00:00Z"})
	}
	return write(t, path, testkit.J(map[string]any{"keys": keys}))
}

const gateID = "gate-prod-1"

func feedPage(s *testkit.Signer, ledger []revfeed.Event, since uint64, issued time.Time) []byte {
	f := revfeed.Feed{SchemaVersion: revfeed.SchemaVersion, GateID: gateID, Production: true, Since: since, Head: uint64(len(ledger)),
		IssuedAt: issued.UTC().Format(time.RFC3339), ExpiresAt: issued.UTC().Add(2 * time.Minute).Format(time.RFC3339), Events: ledger[since:]}
	if since > 0 {
		f.SinceHash = ledger[since-1].Hash
	}
	if f.Head > 0 {
		f.HeadHash = ledger[f.Head-1].Hash
	}
	f.Through = f.Head
	raw, _ := json.Marshal(f)
	sig := ed25519.Sign(s.Priv, revfeed.PAE(revfeed.PayloadType, raw))
	b, _ := json.Marshal(revfeed.Envelope{PayloadType: revfeed.PayloadType, Payload: base64.StdEncoding.EncodeToString(raw),
		Signatures: []revfeed.Signature{{KeyID: s.KeyID(), Sig: base64.StdEncoding.EncodeToString(sig)}}})
	return b
}

func ledger() []revfeed.Event {
	return revfeed.Chain(0, "", []revfeed.Event{
		{Action: revfeed.ActionRevoke, Identifier: testkit.Digest("d"), RecordID: "r-1", At: testkit.T0.Add(20 * time.Minute).Format(time.RFC3339)},
		{Action: revfeed.ActionQuarantine, Identifier: testkit.Digest("7"), RecordID: "q-1", At: testkit.T0.Add(21 * time.Minute).Format(time.RFC3339)},
	})
}

// admission -> execution -> revocation through the CLI, with v2 receipts, JSON key sets, a consumption and the signed revocation feed.
func TestV2LifecycleThroughTheCLI(t *testing.T) {
	e := newEnv(t)
	gk := keySet(t, filepath.Join(e.dir, "gate.keyset.json"), e.gate)
	rk := keySet(t, filepath.Join(e.dir, "rt.keyset.json"), e.rt)
	cons := write(t, filepath.Join(e.dir, "cons.json"), e.gate.Envelope(gateenv.ConsumptionPayloadType, testkit.J(e.gate.ConsumptionPayload())))
	rc2 := write(t, filepath.Join(e.dir, "receipt-v2.json"), e.rt.SignReceiptV2(e.rt.ReceiptV2()))
	for _, a := range [][]string{
		{"ingest", "decision", "--file", e.decision, "--keys", gk, "--db", e.db},
		{"ingest", "authorization", "--file", e.authorization, "--keys", gk, "--db", e.db},
		{"ingest", "receipt", "--file", rc2, "--keys", rk, "--db", e.db},
	} {
		if rc, out, er := do(a...); rc != 0 {
			t.Fatalf("%v: %d %s %s", a, rc, out, er)
		}
	}
	// WP9: without the consume link the chain fails when consumption is required
	if rc, _, _ := do("chain", "--authorization-id", "auth-1", "--require-consumption", "--db", e.db); rc != 2 {
		t.Fatalf("missing consumption: exit %d", rc)
	}
	if rc, out, er := do("ingest", "consumption", "--file", cons, "--keys", gk, "--db", e.db); rc != 0 {
		t.Fatalf("%d %s %s", rc, out, er)
	}
	page := write(t, filepath.Join(e.dir, "feed.json"), feedPage(e.gate, ledger(), 0, time.Now()))
	if rc, out, er := do("ingest", "revocations", "--file", page, "--keys", gk, "--gate-id", gateID, "--require-production", "--db", e.db); rc != 0 || !strings.Contains(out, `"recorded": 2`) {
		t.Fatalf("%d %s %s", rc, out, er)
	}
	rc, out, er := do("chain", "--authorization-id", "auth-1", "--require-consumption", "--db", e.db)
	if rc != 0 {
		t.Fatalf("%d %s %s", rc, out, er)
	}
	var res []struct {
		Complete, Blocked bool
		Chain             []struct{ Kind string }
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || len(res) != 1 || !res[0].Complete || !res[0].Blocked {
		t.Fatalf("%v %s", err, out)
	}
	var k []string
	for _, c := range res[0].Chain {
		k = append(k, c.Kind)
	}
	if strings.Join(k, ">") != "decision>authorization>consumption>run>receipt>revocation" {
		t.Fatalf("chain %v", k)
	}
	if rc, _, _ := do("verify", "--db", e.db); rc != 0 {
		t.Fatal("verify")
	}
	// the v1 receipt of the same run is still accepted next to it (golden-compatible path, hex key file)
	if rc, _, er := do("ingest", "receipt", "--file", e.rcpt, "--keys", e.rtKeys, "--db", e.db); rc != 0 {
		t.Fatalf("v1: %s", er)
	}
	// ... unless it finished after the v2 cut-over
	e2 := newEnv(t)
	if rc, _, _ := do("ingest", "receipt", "--file", e2.rcpt, "--keys", e2.rtKeys, "--v1-not-after", testkit.T0.Format(time.RFC3339), "--db", e2.db); rc != 2 {
		t.Fatal("v1 after cut-over ingested")
	}
}

func TestV2CLIRefusals(t *testing.T) {
	e := newEnv(t)
	gk := keySet(t, filepath.Join(e.dir, "gate.keyset.json"), e.gate)
	rk := keySet(t, filepath.Join(e.dir, "rt.keyset.json"), e.rt)
	for _, a := range [][]string{
		{"ingest", "decision", "--file", e.decision, "--keys", gk, "--db", e.db},
		{"ingest", "authorization", "--file", e.authorization, "--keys", gk, "--db", e.db},
	} {
		if rc, _, er := do(a...); rc != 0 {
			t.Fatal(er)
		}
	}
	// a receipt whose tenant / package / environment does not match the recorded decision is refused at ingest
	for name, f := range map[string]func(*receipt.ReceiptV2){
		"tenant":      func(r *receipt.ReceiptV2) { r.Tenant = "other" },
		"package":     func(r *receipt.ReceiptV2) { r.PackageDigest = testkit.Digest("7") },
		"environment": func(r *receipt.ReceiptV2) { r.Environment = "dev" },
		"tree":        func(r *receipt.ReceiptV2) { r.TreeDigest = testkit.Digest("7") },
	} {
		r := e.rt.ReceiptV2()
		f(&r)
		p := write(t, filepath.Join(e.dir, "bad-"+name+".json"), e.rt.SignReceiptV2(r))
		if rc, _, er := do("ingest", "receipt", "--file", p, "--keys", rk, "--db", e.db); rc != 2 || !strings.Contains(er, "contradicts") {
			t.Errorf("%s: exit %d %s", name, rc, er)
		}
	}
	// a key set entry whose key_id is not its key is refused before anything is read
	bad := write(t, filepath.Join(e.dir, "bad.keyset.json"), testkit.J(map[string]any{"keys": []map[string]any{{"key_id": e.gate.KeyID(), "public_key_hex": e.rt.PubHex()}}}))
	if rc, _, _ := do("ingest", "receipt", "--file", e.rcpt, "--keys", bad, "--db", e.db); rc != 1 {
		t.Error("bad key set accepted")
	}
	// revocation feed: tampered, rolled back and foreign pages are refused and leave the store unchanged
	l := ledger()
	if rc, _, er := do("ingest", "revocations", "--file", write(t, filepath.Join(e.dir, "p1.json"), feedPage(e.gate, l[:1], 0, time.Now())), "--keys", gk, "--gate-id", gateID, "--db", e.db); rc != 0 {
		t.Fatal(er)
	}
	_, before, _ := do("verify", "--db", e.db)
	var env revfeed.Envelope
	_ = json.Unmarshal(feedPage(e.gate, l, 1, time.Now()), &env)
	raw, _ := base64.StdEncoding.DecodeString(env.Payload)
	env.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), "q-1", "q-2", 1)))
	tampered, _ := json.Marshal(env)
	for name, doc := range map[string][]byte{
		"tampered":     tampered,
		"rollback":     feedPage(e.gate, l[:1], 0, time.Now()),
		"other key":    feedPage(e.rt, l, 1, time.Now()),
		"expired page": feedPage(e.gate, l, 1, time.Now().Add(-time.Hour)),
	} {
		p := write(t, filepath.Join(e.dir, "page-"+strings.ReplaceAll(name, " ", "-")+".json"), doc)
		if rc, _, _ := do("ingest", "revocations", "--file", p, "--keys", gk, "--gate-id", gateID, "--db", e.db); rc != 2 {
			t.Errorf("%s: exit %d", name, rc)
		}
		if _, after, _ := do("verify", "--db", e.db); after != before {
			t.Fatalf("%s: a refused page changed the store", name)
		}
	}
	if rc, _, _ := do("ingest", "revocations", "--file", filepath.Join(e.dir, "page-tampered.json"), "--keys", gk, "--db", e.db); rc != 1 {
		t.Error("--gate-id must be required")
	}
}

func TestSpoolIngest(t *testing.T) {
	e := newEnv(t)
	spool := filepath.Join(e.dir, "spool")
	if err := os.Mkdir(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	rk := keySet(t, filepath.Join(e.dir, "rt.keyset.json"), e.rt)
	write(t, filepath.Join(spool, "a-v2.json"), e.rt.SignReceiptV2(e.rt.ReceiptV2()))
	write(t, filepath.Join(spool, "b-v1.json"), e.rt.SignReceipt(testkit.Receipt()))
	write(t, filepath.Join(spool, "notes.txt"), []byte("ignored"))
	if rc, out, er := do("ingest", "spool", "--dir", spool, "--keys", rk, "--db", e.db); rc != 0 || strings.Count(out, `"ingested"`) != 2 {
		t.Fatalf("%d %s %s", rc, out, er)
	}
	// re-running is idempotent; a forged receipt makes the run exit 2 without affecting the others
	other := testkit.NewSigner()
	write(t, filepath.Join(spool, "c-forged.json"), other.SignReceiptV2(other.ReceiptV2()))
	rc, out, _ := do("ingest", "spool", "--dir", spool, "--keys", rk, "--db", e.db)
	if rc != 2 || strings.Count(out, "already recorded") != 2 || !strings.Contains(out, `"refused": 1`) {
		t.Fatalf("%d %s", rc, out)
	}
	if rc, _, _ := do("ingest", "spool", "--keys", rk, "--db", e.db); rc != 1 {
		t.Error("--dir required")
	}
}

func TestSyncRevocations(t *testing.T) {
	e := newEnv(t)
	gk := keySet(t, filepath.Join(e.dir, "gate.keyset.json"), e.gate)
	l := ledger()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cr3t-token-value" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var f revfeed.Feed
		var env revfeed.Envelope
		_ = json.Unmarshal(feedPage(e.gate, l, 0, time.Now()), &env)
		raw, _ := base64.StdEncoding.DecodeString(env.Payload)
		_ = json.Unmarshal(raw, &f)
		if r.URL.Query().Get("since") != "0" {
			w.WriteHeader(http.StatusConflict)
			return
		}
		f.Nonce = r.URL.Query().Get("nonce")
		raw, _ = json.Marshal(f)
		sig := ed25519.Sign(e.gate.Priv, revfeed.PAE(revfeed.PayloadType, raw))
		_ = json.NewEncoder(w).Encode(map[string]any{"head": f.Head, "through": f.Through, "signed_feed": revfeed.Envelope{PayloadType: revfeed.PayloadType,
			Payload: base64.StdEncoding.EncodeToString(raw), Signatures: []revfeed.Signature{{KeyID: e.gate.KeyID(), Sig: base64.StdEncoding.EncodeToString(sig)}}}})
	}))
	defer srv.Close()
	t.Setenv("SKGATE_TOKEN", "s3cr3t-token-value")
	if rc, out, er := do("sync", "revocations", "--url", srv.URL, "--token-env", "SKGATE_TOKEN", "--keys", gk, "--gate-id", gateID, "--require-production", "--db", e.db); rc != 0 {
		t.Fatalf("%d %s %s", rc, out, er)
	}
	// the gate now answers 409 for since=2 (an older ledger was restored): exit 2, nothing changes
	_, before, _ := do("verify", "--db", e.db)
	if rc, _, _ := do("sync", "revocations", "--url", srv.URL, "--token-env", "SKGATE_TOKEN", "--keys", gk, "--gate-id", gateID, "--db", e.db); rc != 2 {
		t.Fatal("rollback not refused")
	}
	if _, after, _ := do("verify", "--db", e.db); after != before {
		t.Fatal("store changed")
	}
	if rc, _, _ := do("sync", "revocations", "--url", srv.URL, "--keys", gk, "--db", e.db); rc != 1 {
		t.Fatal("--gate-id must be required")
	}
}

// skgate statements are checked against the key's window at issued_at; a revoked key verifies nothing.
func TestGateKeyWindowsAtIssuance(t *testing.T) {
	e := newEnv(t)
	issued := testkit.T0.Add(-10 * time.Minute) // DecisionPayload issued_at
	for name, c := range map[string]struct {
		entry map[string]any
		ok    bool
	}{
		"window covers issuance (expired now)": {map[string]any{"not_before": "2026-01-01T00:00:00Z", "not_after": issued.Add(time.Minute).Format(time.RFC3339)}, true},
		"key not yet valid at issuance":        {map[string]any{"not_before": issued.Add(time.Minute).Format(time.RFC3339)}, false},
		"revoked":                              {map[string]any{"revoked": true}, false},
	} {
		c.entry["key_id"], c.entry["public_key_hex"] = e.gate.KeyID(), e.gate.PubHex()
		ks := write(t, filepath.Join(e.dir, strings.ReplaceAll(name, " ", "_")+".json"), testkit.J(map[string]any{"keys": []map[string]any{c.entry}}))
		db := filepath.Join(e.dir, strings.ReplaceAll(name, " ", "_")+".jsonl")
		rc, _, er := do("ingest", "decision", "--file", e.decision, "--keys", ks, "--db", db)
		if (rc == 0) != c.ok {
			t.Errorf("%s: exit %d %s", name, rc, er)
		}
	}
}
