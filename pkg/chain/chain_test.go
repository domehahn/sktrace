package chain_test

import (
	"crypto/ed25519"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/sktrace/internal/testkit"
	"github.com/domehahn/sktrace/pkg/chain"
	"github.com/domehahn/sktrace/pkg/gateenv"
	"github.com/domehahn/sktrace/pkg/ingest"
	"github.com/domehahn/sktrace/pkg/receipt"
	"github.com/domehahn/sktrace/pkg/store"
)

type fixture struct {
	t    *testing.T
	s    *store.Store
	gate *testkit.Signer
	run  *testkit.Signer
}

func newFixture(t *testing.T) *fixture {
	s, err := store.Open(filepath.Join(t.TempDir(), "t.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, s: s, gate: testkit.NewSigner(), run: testkit.NewSigner()}
}

var now = testkit.T0.Add(time.Hour)

func (f *fixture) decision(mut func(map[string]any)) {
	p := f.gate.DecisionPayload()
	if mut != nil {
		mut(p)
	}
	l, err := gateenv.Verify(f.gate.Envelope(gateenv.DecisionPayloadType, testkit.J(p)), gateenv.DecisionPayloadType, []ed25519.PublicKey{f.gate.Pub}, now)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.s.AppendLink(l); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) authorization(mut func(map[string]any)) {
	p := f.gate.AuthorizationPayload()
	if mut != nil {
		mut(p)
	}
	l, err := gateenv.Verify(f.gate.Envelope(gateenv.AuthorizationPayloadType, testkit.J(p)), gateenv.AuthorizationPayloadType, []ed25519.PublicKey{f.gate.Pub}, now)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.s.AppendLink(l); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) receipt(mut func(*receipt.Receipt)) {
	r := testkit.Receipt()
	if mut != nil {
		mut(&r)
	}
	sp, err := ingest.Receipt(f.run.SignReceipt(r), []ed25519.PublicKey{f.run.Pub}, ingest.Options{})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.s.AppendSpan(sp); err != nil {
		f.t.Fatal(err)
	}
}

func one(t *testing.T, f *fixture, sel chain.Selector) chain.Result {
	t.Helper()
	res, err := chain.Build(f.s, sel)
	if err != nil || len(res) != 1 {
		t.Fatalf("%v %v", res, err)
	}
	return res[0]
}

func kinds(r chain.Result) string {
	var k []string
	for _, e := range r.Elements {
		k = append(k, e.Kind)
	}
	return strings.Join(k, ">")
}

func TestCompleteChainIsOrderedDecisionAuthorizationRunReceipt(t *testing.T) {
	f := newFixture(t)
	f.decision(nil)
	f.authorization(nil)
	f.receipt(nil)
	for name, sel := range map[string]chain.Selector{"by authorization": {AuthorizationID: "auth-1"}, "by run": {RunID: "run-1"}, "by decision": {DecisionID: "dec-1"}} {
		r := one(t, f, sel)
		if !r.Complete || kinds(r) != "decision>authorization>run>receipt" || r.DecisionID != "dec-1" {
			t.Errorf("%s: %s complete=%v missing=%v problems=%v", name, kinds(r), r.Complete, r.Missing, r.Problems)
		}
	}
}

func TestEveryMissingLinkFailsTheChain(t *testing.T) {
	cases := map[string]struct {
		build   func(f *fixture)
		missing string
	}{
		"no decision":      {func(f *fixture) { f.authorization(nil); f.receipt(nil) }, chain.Decision},
		"no authorization": {func(f *fixture) { f.decision(nil); f.receipt(nil) }, chain.Authorization},
		"no receipt":       {func(f *fixture) { f.decision(nil); f.authorization(nil) }, chain.Receipt},
	}
	for name, c := range cases {
		f := newFixture(t)
		c.build(f)
		r := one(t, f, chain.Selector{AuthorizationID: "auth-1"})
		if r.Complete || !contains(r.Missing, c.missing) {
			t.Errorf("%s: complete=%v missing=%v", name, r.Complete, r.Missing)
		}
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func TestInconsistentLinksAreReportedAsProblems(t *testing.T) {
	cases := map[string]func(f *fixture){
		"receipt ran another artifact": func(f *fixture) {
			f.decision(nil)
			f.authorization(nil)
			f.receipt(func(r *receipt.Receipt) { r.ArtifactDigest = testkit.Digest("e") })
		},
		"receipt for another run": func(f *fixture) {
			f.decision(nil)
			f.authorization(nil)
			f.receipt(func(r *receipt.Receipt) { r.RunID = "run-other" })
		},
		"receipt names another decision": func(f *fixture) {
			f.decision(nil)
			f.authorization(nil)
			f.receipt(func(r *receipt.Receipt) { r.DecisionID = "dec-other" })
		},
		"authorization names another decision": func(f *fixture) {
			f.decision(nil)
			f.authorization(func(p map[string]any) { p["decision_id"] = "dec-other" })
			f.receipt(func(r *receipt.Receipt) { r.DecisionID = "dec-other" })
		},
		"authorization for another artifact than the decision": func(f *fixture) {
			f.decision(func(p map[string]any) { p["artifact_digest"] = testkit.Digest("e") })
			f.authorization(nil)
			f.receipt(nil)
		},
		"environment differs": func(f *fixture) {
			f.decision(nil)
			f.authorization(func(p map[string]any) { p["environment"] = "staging" })
			f.receipt(nil)
		},
		"run started before the authorization": func(f *fixture) {
			f.decision(nil)
			f.authorization(nil)
			f.receipt(func(r *receipt.Receipt) {
				r.StartedAt = testkit.T0.Add(-time.Minute)
				r.FinishedAt = testkit.T0
			})
		},
		"run started after the authorization expired": func(f *fixture) {
			f.decision(nil)
			f.authorization(nil)
			f.receipt(func(r *receipt.Receipt) {
				r.StartedAt = testkit.T0.Add(31 * time.Minute)
				r.FinishedAt = testkit.T0.Add(32 * time.Minute)
			})
		},
	}
	for name, build := range cases {
		f := newFixture(t)
		build(f)
		res, err := chain.Build(f.s, chain.Selector{AuthorizationID: "auth-1"})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		complete := true
		for _, r := range res {
			complete = complete && r.Complete
		}
		if complete {
			t.Errorf("%s: reported complete", name)
		}
	}
}

func TestMultipleAttemptsAreAllListed(t *testing.T) {
	f := newFixture(t)
	f.decision(nil)
	f.authorization(func(p map[string]any) { p["max_uses"] = 2 })
	f.receipt(nil)
	f.receipt(func(r *receipt.Receipt) {
		r.AttemptID = "att-2"
		r.StartedAt = r.StartedAt.Add(time.Minute)
		r.FinishedAt = r.FinishedAt.Add(time.Minute)
	})
	r := one(t, f, chain.Selector{AuthorizationID: "auth-1"})
	if !r.Complete || kinds(r) != "decision>authorization>run>receipt>run>receipt" {
		t.Fatalf("%s %v %v", kinds(r), r.Missing, r.Problems)
	}
}

func TestUnknownSelectorsAreErrors(t *testing.T) {
	f := newFixture(t)
	f.decision(nil)
	f.authorization(nil)
	f.receipt(nil)
	if _, err := chain.Build(f.s, chain.Selector{AuthorizationID: "nope"}); err == nil {
		t.Error("unknown authorization")
	}
	if _, err := chain.Build(f.s, chain.Selector{}); err == nil {
		t.Error("empty selector")
	}
	if _, err := chain.Build(f.s, chain.Selector{RunID: "run-1", DecisionID: "dec-other"}); err == nil {
		t.Error("selector fields must all match")
	}
}

func TestLocallyRecordedSpansNeverFormAChain(t *testing.T) {
	f := newFixture(t)
	f.decision(nil)
	f.authorization(nil)
	// an unverified span that claims the right keys
	tr := trace_new()
	tr.AuthorizationID, tr.DecisionID, tr.RunID, tr.AttemptID = "auth-1", "dec-1", "run-1", "att-1"
	if err := f.s.AppendSpan(tr); err != nil {
		t.Fatal(err)
	}
	r := one(t, f, chain.Selector{AuthorizationID: "auth-1"})
	if r.Complete || !contains(r.Missing, chain.Receipt) {
		t.Fatalf("a self-reported span completed a chain: %v %v", r.Missing, r.Problems)
	}
}
