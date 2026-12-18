// Package chain answers "which decision allowed this run?" from recorded evidence: decision -> authorization -> [consumption] -> run -> receipt,
// followed by the revocation events of skgate's signed feed that concern the decision (admission -> execution -> revocation).
// Every required link must be present and the identifiers, digests, environment and tenant must agree across links; otherwise the chain is
// incomplete or broken and the query fails (it never reports a partial chain as complete).
package chain

import (
	"fmt"
	"sort"
	"time"

	"github.com/domehahn/sktrace/pkg/store"
	"github.com/domehahn/sktrace/pkg/trace"
)

// Link kinds in order.
const (
	Decision      = "decision"
	Authorization = "authorization"
	Consumption   = "consumption"
	Run           = "run"
	Receipt       = "receipt"
	Revocation    = "revocation"
)

// ClockSkew is the tolerance between skgate's clock (consumed_at) and skrun's (started_at).
const ClockSkew = time.Minute

// DefaultTenant is the tenant skrun writes into a v2 receipt when the authorization has none.
const DefaultTenant = "default"

// Element is one link of the chain; Evidence is the digest of the signed statement behind it.
type Element struct {
	Kind     string            `json:"kind"`
	ID       string            `json:"id"`
	Evidence string            `json:"evidence_digest,omitempty"`
	Detail   map[string]string `json:"detail,omitempty"`
}

// Result is the answer for one authorization.
type Result struct {
	AuthorizationID string    `json:"authorization_id"`
	DecisionID      string    `json:"decision_id,omitempty"`
	Elements        []Element `json:"chain"`
	Missing         []string  `json:"missing,omitempty"`
	Problems        []string  `json:"problems,omitempty"`
	// Blocked is true when a revocation or quarantine of the decision's artifact or evidence is in force in the recorded feed.
	Blocked  bool `json:"blocked,omitempty"`
	Complete bool `json:"complete"`
}

// Selector picks the authorization: by authorization id, or by run id / decision id (resolved through recorded evidence).
type Selector struct {
	AuthorizationID string
	DecisionID      string
	RunID           string
	// RequireConsumption makes skgate's signed consumption of each attempt a required link (missing: "consumption").
	RequireConsumption bool
}

// Build assembles the chain(s). It returns one Result per matching authorization; none matching is an error.
func Build(s *store.Store, sel Selector) ([]Result, error) {
	if sel.AuthorizationID == "" && sel.DecisionID == "" && sel.RunID == "" {
		return nil, fmt.Errorf("give --authorization-id, --decision-id or --run-id")
	}
	ids := map[string]bool{}
	for _, l := range s.Links(store.LinkAuthorization) {
		if (sel.AuthorizationID == "" || l.AuthorizationID == sel.AuthorizationID) && (sel.DecisionID == "" || l.DecisionID == sel.DecisionID) && (sel.RunID == "" || l.RunID == sel.RunID) {
			ids[l.AuthorizationID] = true
		}
	}
	for _, sp := range s.Spans(store.Filter{AuthorizationID: sel.AuthorizationID, DecisionID: sel.DecisionID, RunID: sel.RunID}) {
		if sp.Source == trace.SourceReceipt && sp.AuthorizationID != "" {
			ids[sp.AuthorizationID] = true
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("nothing recorded for this selector")
	}
	var order []string
	for id := range ids {
		order = append(order, id)
	}
	sort.Strings(order)
	var out []Result
	for _, id := range order {
		out = append(out, one(s, id, sel.RequireConsumption))
	}
	return out, nil
}

func one(s *store.Store, authID string, requireConsumption bool) Result {
	r := Result{AuthorizationID: authID}
	problem := func(f string, a ...any) { r.Problems = append(r.Problems, fmt.Sprintf(f, a...)) }

	var auth *store.Link
	for _, l := range s.Links(store.LinkAuthorization) {
		if l.AuthorizationID == authID {
			l := l
			auth = &l
		}
	}
	var receipts []*trace.Span
	for _, sp := range s.Spans(store.Filter{AuthorizationID: authID}) {
		if sp.Source == trace.SourceReceipt {
			receipts = append(receipts, sp)
		}
	}
	decisionID := ""
	switch {
	case auth != nil:
		decisionID = auth.DecisionID
	case len(receipts) > 0:
		decisionID = receipts[0].DecisionID
	}
	r.DecisionID = decisionID
	var dec *store.Link
	for _, l := range s.Links(store.LinkDecision) {
		if l.DecisionID == decisionID {
			l := l
			dec = &l
		}
	}

	if dec == nil {
		r.Missing = append(r.Missing, Decision)
	} else {
		r.Elements = append(r.Elements, Element{Kind: Decision, ID: dec.DecisionID, Evidence: dec.PayloadDigest,
			Detail: map[string]string{"artifact_digest": dec.ArtifactDigest, "environment": dec.Environment, "tenant": dec.Tenant, "signer": dec.SignerKeyID, "issued_at": dec.IssuedAt}})
	}
	if auth == nil {
		r.Missing = append(r.Missing, Authorization)
	} else {
		r.Elements = append(r.Elements, Element{Kind: Authorization, ID: auth.AuthorizationID, Evidence: auth.PayloadDigest,
			Detail: map[string]string{"run_id": auth.RunID, "artifact_digest": auth.ArtifactDigest, "environment": auth.Environment, "tenant": auth.Tenant, "signer": auth.SignerKeyID, "issued_at": auth.IssuedAt, "expires_at": auth.ExpiresAt}})
	}
	if len(receipts) == 0 {
		r.Missing = append(r.Missing, Run, Receipt)
	}
	sort.Slice(receipts, func(i, j int) bool { return receipts[i].StartTime.Before(receipts[j].StartTime) })
	var consumptions []store.Link
	for _, l := range s.Links(store.LinkConsumption) {
		if l.AuthorizationID == authID {
			consumptions = append(consumptions, l)
		}
	}
	missingConsumption := false
	for _, sp := range receipts {
		var cons *store.Link
		for i := range consumptions {
			if consumptions[i].AttemptID == sp.AttemptID {
				cons = &consumptions[i]
			}
		}
		if cons == nil {
			missingConsumption = true
		} else {
			r.Elements = append(r.Elements, Element{Kind: Consumption, ID: cons.AuthorizationID + "/" + cons.AttemptID, Evidence: cons.PayloadDigest,
				Detail: map[string]string{"use_number": fmt.Sprint(cons.UseNumber), "consumed_at": cons.ConsumedAt, "artifact_digest": cons.ArtifactDigest, "signer": cons.SignerKeyID}})
			problems := checkConsumption(*cons, sp, auth)
			r.Problems = append(r.Problems, problems...)
		}
		r.Elements = append(r.Elements,
			Element{Kind: Run, ID: sp.RunID + "/" + sp.AttemptID, Detail: map[string]string{"trace_id": sp.TraceID, "started_at": sp.StartTime.Format(time.RFC3339Nano), "finished_at": sp.EndTime.Format(time.RFC3339Nano), "duration_ms": fmt.Sprint(sp.DurationMs), "status": sp.Status, "aborted": sp.Aborted}},
			Element{Kind: Receipt, ID: sp.ReceiptDigest, Evidence: sp.ReceiptDigest, Detail: map[string]string{"artifact_digest": sp.ArtifactDigest, "package_digest": sp.PackageDigest,
				"environment": sp.Environment, "tenant": sp.Tenant, "trace_id": sp.TraceID, "schema": sp.Attributes["receipt.schema"], "result": sp.Attributes["result"], "signature": "verified at ingest"}})
	}
	if missingConsumption && requireConsumption {
		r.Missing = append(r.Missing, Consumption)
	}

	// consistency across links
	if dec != nil && auth != nil {
		if auth.DecisionID != dec.DecisionID {
			problem("authorization names decision %s, not %s", auth.DecisionID, dec.DecisionID)
		}
		if auth.ArtifactDigest != dec.ArtifactDigest {
			problem("authorization artifact_digest differs from the decision's")
		}
		if auth.Environment != dec.Environment {
			problem("authorization environment %q differs from the decision's %q", auth.Environment, dec.Environment)
		}
		if auth.Tenant != dec.Tenant {
			problem("authorization tenant differs from the decision's")
		}
	}
	for _, sp := range receipts {
		if auth != nil {
			switch {
			case sp.RunID != auth.RunID:
				problem("receipt run_id %s differs from the authorization's %s", sp.RunID, auth.RunID)
			case sp.DecisionID != auth.DecisionID:
				problem("receipt decision_id differs from the authorization's")
			case sp.ArtifactDigest != auth.ArtifactDigest:
				problem("receipt ran artifact %s but the authorization is for %s", sp.ArtifactDigest, auth.ArtifactDigest)
			}
			if iss, err := time.Parse(time.RFC3339, auth.IssuedAt); err == nil && sp.StartTime.Before(iss) {
				problem("run started before the authorization was issued")
			}
			if exp, err := time.Parse(time.RFC3339, auth.ExpiresAt); err == nil && sp.StartTime.After(exp) {
				problem("run started after the authorization expired")
			}
		}
		if dec != nil && sp.DecisionID != dec.DecisionID {
			problem("receipt decision_id differs from the decision's")
		}
		if dec != nil && sp.DecisionID == dec.DecisionID && sp.ArtifactDigest != dec.ArtifactDigest {
			problem("receipt ran tree %s but the decision admitted %s", sp.ArtifactDigest, dec.ArtifactDigest)
		}
		// v2 receipts sign package digest, environment and tenant: they must be the ones the decision and the authorization admitted
		for _, l := range []*store.Link{dec, auth} {
			if l != nil {
				r.Problems = append(r.Problems, scopeProblems(sp, *l)...)
			}
		}
	}
	r.Elements, r.Problems, r.Blocked = revocations(s, r.Elements, r.Problems, dec, auth, receipts)
	r.Complete = len(r.Missing) == 0 && len(r.Problems) == 0
	return r
}

// admission is skgate's admission digest of a decision or authorization: package_digest when it has one, else artifact_digest.
func admission(l store.Link) string {
	if l.PackageDigest != "" {
		return l.PackageDigest
	}
	return l.ArtifactDigest
}

// CheckReceipt compares a receipt span with a recorded decision or authorization it names. It returns the disagreements: tree digest, and for a
// v2 receipt (which signs them) package digest, environment and tenant. An empty result means the receipt is consistent with the link.
func CheckReceipt(sp *trace.Span, l store.Link) []string {
	var out []string
	kind := l.Type
	if sp.DecisionID != l.DecisionID {
		return []string{fmt.Sprintf("receipt names decision %s, not the %s's %s", sp.DecisionID, kind, l.DecisionID)}
	}
	if kind == store.LinkAuthorization && sp.AuthorizationID != l.AuthorizationID {
		return []string{fmt.Sprintf("receipt names authorization %s, not %s", sp.AuthorizationID, l.AuthorizationID)}
	}
	if sp.ArtifactDigest != l.ArtifactDigest {
		out = append(out, fmt.Sprintf("receipt tree digest %s differs from the %s's artifact_digest %s", sp.ArtifactDigest, kind, l.ArtifactDigest))
	}
	return append(out, scopeProblems(sp, l)...)
}

// scopeProblems compares what a v2 receipt signs beyond v1 (package digest, environment, tenant) with a decision or authorization.
func scopeProblems(sp *trace.Span, l store.Link) []string {
	var out []string
	kind := l.Type
	if sp.PackageDigest != "" && sp.PackageDigest != admission(l) {
		out = append(out, fmt.Sprintf("receipt package_digest %s differs from the %s's admitted package %s", sp.PackageDigest, kind, admission(l)))
	}
	if sp.Environment != "" && sp.Environment != l.Environment {
		out = append(out, fmt.Sprintf("receipt environment %q differs from the %s's %q", sp.Environment, kind, l.Environment))
	}
	want := l.Tenant
	if want == "" {
		want = DefaultTenant
	}
	if sp.Tenant != "" && sp.Tenant != want {
		out = append(out, fmt.Sprintf("receipt tenant %q differs from the %s's %q", sp.Tenant, kind, want))
	}
	return out
}

// CheckAgainstStore compares a receipt span with the decision and authorization it names, when they are recorded. Used at ingest to refuse a
// receipt that contradicts recorded signed statements.
func CheckAgainstStore(s *store.Store, sp *trace.Span) []string {
	var out []string
	for _, l := range s.Links(store.LinkDecision) {
		if l.DecisionID == sp.DecisionID {
			out = append(out, CheckReceipt(sp, l)...)
		}
	}
	for _, l := range s.Links(store.LinkAuthorization) {
		if l.AuthorizationID == sp.AuthorizationID {
			out = append(out, CheckReceipt(sp, l)...)
			if sp.RunID != l.RunID {
				out = append(out, fmt.Sprintf("receipt run_id %s differs from the authorization's %s", sp.RunID, l.RunID))
			}
		}
	}
	return out
}

func checkConsumption(c store.Link, sp *trace.Span, auth *store.Link) []string {
	var out []string
	if c.RunID != sp.RunID || c.DecisionID != sp.DecisionID {
		out = append(out, fmt.Sprintf("consumption of attempt %s is for run %s / decision %s, the receipt for run %s / decision %s", c.AttemptID, c.RunID, c.DecisionID, sp.RunID, sp.DecisionID))
	}
	if sp.Environment != "" && c.Environment != sp.Environment {
		out = append(out, fmt.Sprintf("consumption environment %q differs from the receipt's %q", c.Environment, sp.Environment))
	}
	if sp.PackageDigest != "" && c.ArtifactDigest != sp.PackageDigest {
		out = append(out, "consumption artifact_digest differs from the receipt's package_digest")
	}
	if auth != nil {
		if c.ArtifactDigest != admission(*auth) {
			out = append(out, "consumption artifact_digest differs from the authorization's admitted digest")
		}
		if c.Environment != auth.Environment {
			out = append(out, "consumption environment differs from the authorization's")
		}
	}
	if at, err := time.Parse(time.RFC3339, c.ConsumedAt); err != nil {
		out = append(out, "consumption consumed_at is invalid")
	} else if sp.StartTime.Add(ClockSkew).Before(at) {
		out = append(out, fmt.Sprintf("run of attempt %s started before skgate consumed it", c.AttemptID))
	}
	return out
}

func applies(record, question string) bool {
	return record == "" || question == "" || record == question
}

// revocations appends the recorded feed events that concern the decision (its artifact and package digests, its evidence) in the decision's
// environment and tenant (skgate's scoping rule; an untenanted decision is concerned by every tenant's record). A run that started while such a
// revocation or quarantine was in force is a problem: it should never have been admitted to run.
func revocations(s *store.Store, els []Element, problems []string, dec, auth *store.Link, receipts []*trace.Span) ([]Element, []string, bool) {
	ids := map[string]bool{}
	env, tenant := "", ""
	for _, l := range []*store.Link{dec, auth} {
		if l == nil {
			continue
		}
		ids[l.ArtifactDigest], ids[admission(*l)] = true, true
		if l.EvidenceDigest != "" {
			ids["evidence:"+l.EvidenceDigest] = true
		}
		env, tenant = l.Environment, l.Tenant
	}
	for _, sp := range receipts {
		ids[sp.ArtifactDigest] = true
		if sp.PackageDigest != "" {
			ids[sp.PackageDigest] = true
		}
		if env == "" {
			env = sp.Environment
		}
	}
	delete(ids, "")
	type rec struct{ action, identifier, at string }
	var relevant []store.Revocation
	for _, ev := range s.Revocations("") {
		if ids[ev.Identifier] && applies(ev.Environment, env) && applies(ev.Tenant, tenant) {
			relevant = append(relevant, ev)
		} else if ev.Action == "unquarantine" {
			relevant = append(relevant, ev) // may lift a relevant quarantine; filtered by record id below
		}
	}
	inForce := func(until time.Time, all bool) map[string]rec {
		m := map[string]rec{}
		for _, ev := range relevant {
			at, err := time.Parse(time.RFC3339, ev.At)
			if !all && (err != nil || at.After(until)) {
				continue
			}
			key := ev.GateID + "/" + ev.RecordID
			if ev.Action == "unquarantine" {
				delete(m, key)
			} else {
				m[key] = rec{ev.Action, ev.Identifier, ev.At}
			}
		}
		return m
	}
	known := inForce(time.Time{}, true)
	seen := map[string]bool{}
	for _, ev := range relevant {
		key := ev.GateID + "/" + ev.RecordID
		if ev.Action == "unquarantine" && !seen[key] {
			continue // lifts a record that does not concern this decision
		}
		seen[key] = true
		els = append(els, Element{Kind: Revocation, ID: key, Evidence: ev.FeedDigest, Detail: map[string]string{"action": ev.Action, "identifier": ev.Identifier,
			"environment": ev.Environment, "tenant": ev.Tenant, "at": ev.At, "gate_id": ev.GateID, "sequence": fmt.Sprint(ev.Sequence), "signer": ev.SignerKeyID}})
	}
	for _, sp := range receipts {
		m := inForce(sp.StartTime, false)
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			r := m[k]
			problems = append(problems, fmt.Sprintf("run %s/%s started at %s while %s of %s (since %s) was in force", sp.RunID, sp.AttemptID,
				sp.StartTime.Format(time.RFC3339), r.action, r.identifier, r.at))
		}
	}
	return els, problems, len(known) > 0
}
