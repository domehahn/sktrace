package chain_test

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"

	"github.com/domehahn/sktrace/internal/testkit"
	"github.com/domehahn/sktrace/pkg/chain"
	"github.com/domehahn/sktrace/pkg/gateenv"
	"github.com/domehahn/sktrace/pkg/ingest"
	"github.com/domehahn/sktrace/pkg/receipt"
	"github.com/domehahn/sktrace/pkg/store"
)

func (f *fixture) receiptV2(mut func(*receipt.ReceiptV2)) {
	r := f.run.ReceiptV2()
	if mut != nil {
		mut(&r)
	}
	sp, err := ingest.ReceiptV2(f.run.SignReceiptV2(r), []receipt.VerifyKey{f.run.VerifyKey()}, ingest.Options{})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.s.AppendSpan(sp); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) consumption(mut func(map[string]any)) {
	p := f.gate.ConsumptionPayload()
	if mut != nil {
		mut(p)
	}
	l, err := gateenv.Verify(f.gate.Envelope(gateenv.ConsumptionPayloadType, testkit.J(p)), gateenv.ConsumptionPayloadType, []ed25519.PublicKey{f.gate.Pub}, now)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.s.AppendLink(l); err != nil {
		f.t.Fatal(err)
	}
}

// revocations records feed events of gate g (already verified: the feed verifier is tested in pkg/revocations).
func (f *fixture) revocations(g string, evs ...revfeed.Event) {
	seq, hash := f.s.RevocationHead(g)
	var out []store.Revocation
	for _, e := range revfeed.Chain(seq, hash, evs) {
		out = append(out, store.Revocation{GateID: g, Sequence: e.Sequence, Action: e.Action, Identifier: e.Identifier, Environment: e.Environment, Tenant: e.Tenant,
			RecordID: e.RecordID, At: e.At, Prev: e.Prev, Hash: e.Hash, FeedDigest: testkit.Digest("9"), SignerKeyID: f.gate.KeyID()})
	}
	if err := f.s.AppendRevocations(g, seq, hash, out); err != nil {
		f.t.Fatal(err)
	}
}

func at(d time.Duration) string { return testkit.T0.Add(d).Format(time.RFC3339) }

func kindList(r chain.Result) string {
	var k []string
	for _, e := range r.Elements {
		k = append(k, e.Kind)
	}
	return strings.Join(k, ",")
}

// admission -> execution -> revocation: a v2 receipt, its consumption, and a revocation recorded after the run.
func TestV2ChainAdmissionExecutionRevocation(t *testing.T) {
	f := newFixture(t)
	f.decision(nil)
	f.authorization(nil)
	f.consumption(nil)
	f.receiptV2(nil)
	f.revocations("gate-1", revfeed.Event{Action: revfeed.ActionRevoke, Identifier: testkit.Digest("d"), RecordID: "r-1", At: at(20 * time.Minute)})
	r := one(t, f, chain.Selector{AuthorizationID: "auth-1", RequireConsumption: true})
	if !r.Complete || len(r.Problems) != 0 || len(r.Missing) != 0 {
		t.Fatalf("%+v", r)
	}
	if got := kindList(r); got != "decision,authorization,consumption,run,receipt,revocation" {
		t.Fatalf("chain order %s", got)
	}
	if !r.Blocked {
		t.Fatal("revocation in force not reported")
	}
	rc := r.Elements[4]
	if rc.Detail["package_digest"] != testkit.Digest("d") || rc.Detail["tenant"] != "default" || rc.Detail["environment"] != "prod" || rc.Detail["trace_id"] != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("%+v", rc)
	}
	// by run id and by decision id too
	if r2 := one(t, f, chain.Selector{RunID: "run-1"}); !r2.Complete {
		t.Fatalf("%+v", r2)
	}
}

// WP9: a chain with a missing consume link fails when consumption is required.
func TestV2ChainMissingConsumption(t *testing.T) {
	f := newFixture(t)
	f.decision(nil)
	f.authorization(nil)
	f.receiptV2(nil)
	if r := one(t, f, chain.Selector{AuthorizationID: "auth-1"}); !r.Complete {
		t.Fatalf("without the requirement the chain is complete: %+v", r)
	}
	r := one(t, f, chain.Selector{AuthorizationID: "auth-1", RequireConsumption: true})
	if r.Complete || len(r.Missing) != 1 || r.Missing[0] != chain.Consumption {
		t.Fatalf("%+v", r)
	}
	// a consumption of another attempt does not count
	f.consumption(func(p map[string]any) { p["attempt_id"] = "attempt-other-0123456789" })
	if r := one(t, f, chain.Selector{AuthorizationID: "auth-1", RequireConsumption: true}); r.Complete {
		t.Fatalf("%+v", r)
	}
}

// A v2 receipt whose decision, digests, environment or tenant do not match the referenced decision is flagged.
func TestV2ReceiptDecisionMismatchFlagged(t *testing.T) {
	cases := map[string]struct {
		dec func(map[string]any)
		rc  func(*receipt.ReceiptV2)
	}{
		"package digest":         {rc: func(r *receipt.ReceiptV2) { r.PackageDigest = testkit.Digest("7") }},
		"tenant":                 {rc: func(r *receipt.ReceiptV2) { r.Tenant = "other" }},
		"tenant of the decision": {dec: func(p map[string]any) { p["tenant"] = "acme" }},
		"environment":            {rc: func(r *receipt.ReceiptV2) { r.Environment = "staging" }},
		"tree digest":            {rc: func(r *receipt.ReceiptV2) { r.TreeDigest = testkit.Digest("7") }},
		"decision id":            {rc: func(r *receipt.ReceiptV2) { r.DecisionID = "dec-2" }},
		"package (decision without package digest)": {dec: func(p map[string]any) { delete(p, "package_digest") }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.decision(c.dec)
			f.authorization(func(p map[string]any) {
				if c.dec != nil {
					c.dec(p)
				}
			})
			f.receiptV2(c.rc)
			res, err := chain.Build(f.s, chain.Selector{AuthorizationID: "auth-1"})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range res {
				if r.Complete {
					t.Fatalf("mismatch not flagged: %+v", r)
				}
			}
			// the same receipt is refused at ingest against the recorded statements
			sp := f.s.Spans(store.Filter{AuthorizationID: "auth-1"})
			if len(sp) == 1 && len(chain.CheckAgainstStore(f.s, sp[0])) == 0 {
				t.Fatal("CheckAgainstStore found nothing")
			}
		})
	}
	// tenant: an explicit tenant on the decision is matched exactly
	f := newFixture(t)
	f.decision(func(p map[string]any) { p["tenant"] = "acme" })
	f.authorization(func(p map[string]any) { p["tenant"] = "acme" })
	f.receiptV2(func(r *receipt.ReceiptV2) { r.Tenant = "acme" })
	if r := one(t, f, chain.Selector{AuthorizationID: "auth-1"}); !r.Complete {
		t.Fatalf("%+v", r)
	}
}

func TestV2RunAfterRevocationFlagged(t *testing.T) {
	for name, c := range map[string]struct {
		evs     []revfeed.Event
		problem bool
		shown   int
	}{
		"revoked before the run":         {evs: []revfeed.Event{{Action: revfeed.ActionRevoke, Identifier: testkit.Digest("d"), RecordID: "r", At: at(0)}}, problem: true, shown: 1},
		"tree digest quarantined before": {evs: []revfeed.Event{{Action: revfeed.ActionQuarantine, Identifier: testkit.Digest("a"), Environment: "prod", RecordID: "q", At: at(0)}}, problem: true, shown: 1},
		"evidence revoked before":        {evs: []revfeed.Event{{Action: revfeed.ActionRevoke, Identifier: "evidence:" + testkit.Digest("5"), RecordID: "e", At: at(0)}}, problem: true, shown: 1},
		"quarantine lifted before the run": {evs: []revfeed.Event{
			{Action: revfeed.ActionQuarantine, Identifier: testkit.Digest("d"), RecordID: "q", At: at(0)},
			{Action: revfeed.ActionUnquarantine, Identifier: testkit.Digest("d"), RecordID: "q", At: at(30 * time.Second)}}, shown: 2},
		"other environment":     {evs: []revfeed.Event{{Action: revfeed.ActionRevoke, Identifier: testkit.Digest("d"), Environment: "dev", RecordID: "r", At: at(0)}}},
		"other tenant":          {evs: []revfeed.Event{{Action: revfeed.ActionRevoke, Identifier: testkit.Digest("d"), Tenant: "other", RecordID: "r", At: at(0)}}},
		"other artifact":        {evs: []revfeed.Event{{Action: revfeed.ActionRevoke, Identifier: testkit.Digest("8"), RecordID: "r", At: at(0)}}},
		"revoked after the run": {evs: []revfeed.Event{{Action: revfeed.ActionRevoke, Identifier: testkit.Digest("d"), RecordID: "r", At: at(time.Hour)}}, shown: 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.decision(func(p map[string]any) { p["tenant"], p["evidence_digest"] = "acme", testkit.Digest("5") })
			f.authorization(func(p map[string]any) { p["tenant"] = "acme" })
			f.receiptV2(func(r *receipt.ReceiptV2) { r.Tenant = "acme" })
			f.revocations("gate-1", c.evs...)
			r := one(t, f, chain.Selector{AuthorizationID: "auth-1"})
			if r.Complete == c.problem {
				t.Fatalf("complete=%v problems=%v", r.Complete, r.Problems)
			}
			n := 0
			for _, e := range r.Elements {
				if e.Kind == chain.Revocation {
					n++
				}
			}
			if n != c.shown {
				t.Fatalf("%d revocation elements, want %d: %+v", n, c.shown, r.Elements)
			}
		})
	}
}

func TestConsumptionMismatchFlagged(t *testing.T) {
	for name, mut := range map[string]func(map[string]any){
		"consumed after the run started": func(p map[string]any) { p["consumed_at"] = at(10 * time.Minute) },
		"another admitted artifact":      func(p map[string]any) { p["artifact_digest"] = testkit.Digest("7") },
		"another environment":            func(p map[string]any) { p["environment"] = "dev" },
		"another run":                    func(p map[string]any) { p["run_id"] = "run-9" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.decision(nil)
			f.authorization(nil)
			f.consumption(mut)
			f.receiptV2(nil)
			if r := one(t, f, chain.Selector{AuthorizationID: "auth-1", RequireConsumption: true}); r.Complete {
				t.Fatalf("%+v", r)
			}
		})
	}
}

func TestConsumptionReplayIsTheSameFact(t *testing.T) {
	f := newFixture(t)
	f.consumption(nil)
	p := f.gate.ConsumptionPayload()
	p["replay"], p["issued_at"] = true, at(2*time.Minute)
	l, err := gateenv.Verify(f.gate.Envelope(gateenv.ConsumptionPayloadType, testkit.J(p)), gateenv.ConsumptionPayloadType, []ed25519.PublicKey{f.gate.Pub}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.AppendLink(l); err != store.ErrDuplicate {
		t.Fatalf("replayed consumption: %v", err)
	}
	p["use_number"], p["max_uses"] = 2, 2
	l, _ = gateenv.Verify(f.gate.Envelope(gateenv.ConsumptionPayloadType, testkit.J(p)), gateenv.ConsumptionPayloadType, []ed25519.PublicKey{f.gate.Pub}, now)
	if err := f.s.AppendLink(l); err == nil || err == store.ErrDuplicate {
		t.Fatalf("another use of the same attempt: %v", err)
	}
}

// The decision/authorization artifact comparison is reported on its own (it is not only implied by the receipt checks).
func TestAuthorizationArtifactMismatchIsAProblemOfItsOwn(t *testing.T) {
	f := newFixture(t)
	f.decision(func(p map[string]any) { p["artifact_digest"] = testkit.Digest("e") })
	f.authorization(nil)
	r := one(t, f, chain.Selector{AuthorizationID: "auth-1"})
	found := false
	for _, p := range r.Problems {
		found = found || strings.Contains(p, "authorization artifact_digest differs from the decision's")
	}
	if !found || r.Complete {
		t.Fatalf("%+v", r)
	}
}
