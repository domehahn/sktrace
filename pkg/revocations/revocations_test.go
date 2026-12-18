package revocations_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"

	"github.com/domehahn/sktrace/internal/testkit"
	"github.com/domehahn/sktrace/pkg/receipt"
	"github.com/domehahn/sktrace/pkg/revocations"
	"github.com/domehahn/sktrace/pkg/store"
)

// gate is a stand-in for skgate's ledger and feed endpoint: it signs pages exactly like skgate (revfeed types, DSSE over PAE, decision key).
type gate struct {
	id     string
	signer *testkit.Signer
	ledger []revfeed.Event
	now    time.Time
}

func newGate() *gate {
	return &gate{id: "gate-prod-1", signer: testkit.NewSigner(), now: testkit.T0.Add(time.Hour)}
}

func (g *gate) add(evs ...revfeed.Event) {
	seq, hash := uint64(len(g.ledger)), ""
	if seq > 0 {
		hash = g.ledger[seq-1].Hash
	}
	g.ledger = append(g.ledger, revfeed.Chain(seq, hash, evs)...)
}

func (g *gate) feed(since uint64, max int, nonce string) revfeed.Feed {
	f := revfeed.Feed{SchemaVersion: revfeed.SchemaVersion, GateID: g.id, Production: true, Since: since, Head: uint64(len(g.ledger)), Nonce: nonce,
		IssuedAt: g.now.Format(time.RFC3339), ExpiresAt: g.now.Add(time.Minute).Format(time.RFC3339), Events: []revfeed.Event{}}
	if since > 0 {
		f.SinceHash = g.ledger[since-1].Hash
	}
	if f.Head > 0 {
		f.HeadHash = g.ledger[f.Head-1].Hash
	}
	for i := since; i < f.Head && len(f.Events) < max; i++ {
		f.Events = append(f.Events, g.ledger[i])
	}
	f.Through = since + uint64(len(f.Events))
	return f
}

func sign(s *testkit.Signer, f revfeed.Feed) []byte {
	raw, _ := json.Marshal(f)
	sig := ed25519.Sign(s.Priv, revfeed.PAE(revfeed.PayloadType, raw))
	b, _ := json.Marshal(revfeed.Envelope{PayloadType: revfeed.PayloadType, Payload: base64.StdEncoding.EncodeToString(raw),
		Signatures: []revfeed.Signature{{KeyID: s.KeyID(), Sig: base64.StdEncoding.EncodeToString(sig)}}})
	return b
}

func (g *gate) page(since uint64, max int, nonce string) []byte {
	return sign(g.signer, g.feed(since, max, nonce))
}

func (g *gate) opts() revocations.Options {
	return revocations.Options{GateID: g.id, Keys: []receipt.VerifyKey{g.signer.VerifyKey()}, RequireProduction: true, Now: g.now.Add(10 * time.Second)}
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func revokeEvents() []revfeed.Event {
	return []revfeed.Event{
		{Action: revfeed.ActionQuarantine, Identifier: testkit.Digest("d"), Environment: "prod", RecordID: "q-1", At: testkit.T0.Add(10 * time.Minute).Format(time.RFC3339)},
		{Action: revfeed.ActionRevoke, Identifier: testkit.Digest("d"), RecordID: "r-1", At: testkit.T0.Add(20 * time.Minute).Format(time.RFC3339)},
	}
}

func TestFeedPagesAreVerifiedAndRecorded(t *testing.T) {
	g := newGate()
	g.add(revokeEvents()...)
	st := openStore(t)
	res, err := revocations.IngestPage(st, g.page(0, 500, ""), g.opts())
	if err != nil || res.Recorded != 2 || res.Through != 2 || res.Head != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	state, err := revocations.StateOf(st, g.id)
	if err != nil || state.Head != 2 || state.HeadHash != g.ledger[1].Hash || !state.Revoked(testkit.Digest("d"), "prod", "default") || !state.Quarantined(testkit.Digest("d"), "prod", "") {
		t.Fatalf("%+v %v", state, err)
	}
	// the next page continues; an unquarantine lifts the record
	g.add(revfeed.Event{Action: revfeed.ActionUnquarantine, Identifier: testkit.Digest("d"), Environment: "prod", RecordID: "q-1", At: testkit.T0.Add(30 * time.Minute).Format(time.RFC3339)})
	if _, err := revocations.IngestPage(st, g.page(2, 500, ""), g.opts()); err != nil {
		t.Fatal(err)
	}
	state, _ = revocations.StateOf(st, g.id)
	if state.Head != 3 || state.Quarantined(testkit.Digest("d"), "prod", "") || !state.Revoked(testkit.Digest("d"), "prod", "") {
		t.Fatalf("%+v", state)
	}
	recs := st.Revocations(g.id)
	if len(recs) != 3 || recs[0].SignerKeyID != g.signer.KeyID() || !store.ValidDigest(recs[0].FeedDigest) {
		t.Fatalf("%+v", recs)
	}
	// an empty page at the head is accepted and records nothing
	if res, err := revocations.IngestPage(st, g.page(3, 500, ""), g.opts()); err != nil || res.Recorded != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	// the store hash chain still verifies with revocation entries in it
	if _, _, err := store.Verify(st.Path()); err != nil {
		t.Fatal(err)
	}
}

// Every refused page leaves the recorded state exactly as it was.
func TestRefusedPagesNeverAlterState(t *testing.T) {
	g := newGate()
	g.add(revokeEvents()...)
	st := openStore(t)
	if _, err := revocations.IngestPage(st, g.page(0, 1, ""), g.opts()); err != nil { // first event only
		t.Fatal(err)
	}
	g.add(revfeed.Event{Action: revfeed.ActionRevoke, Identifier: "key:sha256:" + strings.Repeat("9", 64), RecordID: "r-2", At: testkit.T0.Add(40 * time.Minute).Format(time.RFC3339)})
	before, beforeHash := st.Head()
	stateBefore, _ := revocations.StateOf(st, g.id)

	tamperPayload := func(doc []byte, f func(*revfeed.Feed)) []byte { // modified content, original signature
		var env revfeed.Envelope
		_ = json.Unmarshal(doc, &env)
		raw, _ := base64.StdEncoding.DecodeString(env.Payload)
		var fd revfeed.Feed
		_ = json.Unmarshal(raw, &fd)
		f(&fd)
		raw, _ = json.Marshal(fd)
		env.Payload = base64.StdEncoding.EncodeToString(raw)
		b, _ := json.Marshal(env)
		return b
	}
	resigned := func(f func(*revfeed.Feed)) []byte {
		fd := g.feed(1, 500, "")
		f(&fd)
		return sign(g.signer, fd)
	}
	other := testkit.NewSigner()
	g2 := *g
	g2.id = "gate-other"
	revokedKey := g.signer.VerifyKey()
	revokedKey.Revoked = true

	cases := map[string]struct {
		doc  []byte
		opt  func(*revocations.Options)
		want error
	}{
		"tampered event (signature)":     {doc: tamperPayload(g.page(1, 500, ""), func(f *revfeed.Feed) { f.Events[0].Identifier = testkit.Digest("0") }), want: revfeed.ErrSignature},
		"signed by another key":          {doc: sign(other, g.feed(1, 500, "")), want: revfeed.ErrSignature},
		"revoked decision key":           {doc: g.page(1, 500, ""), opt: func(o *revocations.Options) { o.Keys = []receipt.VerifyKey{revokedKey} }, want: revfeed.ErrSignature},
		"rollback (older page replayed)": {doc: g.page(0, 500, ""), want: revfeed.ErrRollback},
		"gap (skips an event)":           {doc: resigned(func(f *revfeed.Feed) { f.Since, f.SinceHash, f.Events = 2, g.ledger[1].Hash, f.Events[1:] }), want: revfeed.ErrGap},
		"fork (another history)":         {doc: resigned(func(f *revfeed.Feed) { f.SinceHash = "sha256:" + strings.Repeat("1", 64) }), want: revfeed.ErrFork},
		"event hash does not chain":      {doc: resigned(func(f *revfeed.Feed) { f.Events[0].Identifier = testkit.Digest("0") }), want: revfeed.ErrFork},
		"lies about through":             {doc: resigned(func(f *revfeed.Feed) { f.Through++ }), want: revfeed.ErrGap},
		"another gate":                   {doc: sign(g.signer, g2.feed(1, 500, "")), want: revfeed.ErrGate},
		"non-production gate":            {doc: resigned(func(f *revfeed.Feed) { f.Production = false }), want: revfeed.ErrGate},
		"expired page":                   {doc: g.page(1, 500, ""), opt: func(o *revocations.Options) { o.Now = g.now.Add(2 * time.Minute) }, want: revfeed.ErrStale},
		"page valid for too long":        {doc: resigned(func(f *revfeed.Feed) { f.ExpiresAt = g.now.Add(time.Hour).Format(time.RFC3339) }), want: revfeed.ErrStale},
		"answers another nonce":          {doc: g.page(1, 500, "nonce-aaaaaaaaaaaaaaaa"), opt: func(o *revocations.Options) { o.Nonce = "nonce-bbbbbbbbbbbbbbbb" }, want: revfeed.ErrNonce},
		"unknown member":                 {doc: []byte(strings.Replace(string(g.page(1, 500, "")), `{"payload"`, `{"x":1,"payload"`, 1))},
		"duplicate member":               {doc: []byte(strings.Replace(string(g.page(1, 500, "")), `{"payload"`, `{"payloadType":"x","payload"`, 1))},
		"wrong payload type":             {doc: []byte(strings.Replace(string(g.page(1, 500, "")), revfeed.PayloadType, "application/vnd.skgate.decision.v1+json", 1))},
		"garbage":                        {doc: []byte("{")},
	}
	for name, c := range cases {
		o := g.opts()
		if c.opt != nil {
			c.opt(&o)
		}
		_, err := revocations.IngestPage(st, c.doc, o)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if n, h := st.Head(); n != before || h != beforeHash {
			t.Fatalf("%s: a refused page changed the store", name)
		}
		if s, _ := revocations.StateOf(st, g.id); s.Head != stateBefore.Head || s.HeadHash != stateBefore.HeadHash || len(s.Records) != len(stateBefore.Records) {
			t.Fatalf("%s: a refused page changed the state", name)
		}
	}
	// the genuine continuation is still accepted afterwards
	if res, err := revocations.IngestPage(st, g.page(1, 500, ""), g.opts()); err != nil || res.Recorded != 2 {
		t.Fatalf("%+v %v", res, err)
	}
}

// Two verifications of the same page against the same state: only the first may record; the second is refused under the store lock.
func TestConcurrentIngestOfOnePageRecordsOnce(t *testing.T) {
	g := newGate()
	g.add(revokeEvents()...)
	st := openStore(t)
	doc := g.page(0, 500, "")
	cur, _, f, fd, kid, err := revocations.Verify(st, doc, g.opts())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := revocations.IngestPage(st, doc, g.opts()); err != nil {
		t.Fatal(err)
	}
	var evs []store.Revocation
	for _, e := range f.Events {
		evs = append(evs, store.Revocation{GateID: g.id, Sequence: e.Sequence, Action: e.Action, Identifier: e.Identifier, Environment: e.Environment,
			RecordID: e.RecordID, At: e.At, Prev: e.Prev, Hash: e.Hash, FeedDigest: fd, SignerKeyID: kid})
	}
	if err := st.AppendRevocations(g.id, cur.Head, cur.HeadHash, evs); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale append: %v", err)
	}
	if len(st.Revocations(g.id)) != 2 {
		t.Fatal("events recorded twice")
	}
}

func TestWholeFeedAnswerIsAccepted(t *testing.T) {
	g := newGate()
	g.add(revokeEvents()...)
	st := openStore(t)
	ans, _ := json.Marshal(map[string]any{"head": 2, "through": 2, "signed_feed": json.RawMessage(g.page(0, 500, ""))})
	if _, err := revocations.IngestPage(st, ans, g.opts()); err != nil {
		t.Fatal(err)
	}
	bad, _ := json.Marshal(map[string]any{"head": 2, "through": 2, "signed_feed": json.RawMessage(g.page(2, 500, "")), "note": "x"})
	if _, err := revocations.IngestPage(st, bad, g.opts()); err == nil {
		t.Fatal("unknown member in the answer accepted")
	}
}

func TestSyncPagesUntilTheHeadAndRefusesARollback(t *testing.T) {
	g := newGate()
	g.add(revokeEvents()...)
	g.add(revfeed.Event{Action: revfeed.ActionRevoke, Identifier: testkit.Digest("7"), RecordID: "r-3", At: testkit.T0.Add(50 * time.Minute).Format(time.RFC3339)})
	behind := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/revocations/feed" || r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
		if behind || since > uint64(len(g.ledger)) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		f := g.feed(since, 2, r.URL.Query().Get("nonce")) // two events per page
		_ = json.NewEncoder(w).Encode(map[string]any{"head": f.Head, "through": f.Through, "signed_feed": json.RawMessage(sign(g.signer, f))})
	}))
	defer srv.Close()
	st := openStore(t)
	c := revocations.Client{BaseURL: srv.URL, Token: "tok"}
	res, err := c.Sync(context.Background(), st, g.opts())
	if err != nil || len(res) != 2 || len(st.Revocations(g.id)) != 3 {
		t.Fatalf("%+v %v", res, err)
	}
	// the gate restored an older ledger: 409 is a rollback, nothing changes
	behind = true
	n, h := st.Head()
	if _, err := c.Sync(context.Background(), st, g.opts()); !errors.Is(err, revfeed.ErrRollback) {
		t.Fatalf("%v", err)
	}
	if n2, h2 := st.Head(); n2 != n || h2 != h {
		t.Fatal("state changed")
	}
	// a token is never sent in clear text to a remote host
	if _, err := (revocations.Client{BaseURL: "http://skgate.example", Token: "tok"}).Sync(context.Background(), st, g.opts()); err == nil || !strings.Contains(err.Error(), "plain http") {
		t.Fatalf("%v", err)
	}
}
