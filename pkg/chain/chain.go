// Package chain answers "which decision allowed this run?" from recorded evidence: decision -> authorization -> run -> receipt.
// Every link must be present and the identifiers and digests must agree across links; otherwise the chain is incomplete or broken
// and the query fails (it never reports a partial chain as complete).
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
	Run           = "run"
	Receipt       = "receipt"
)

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
	Complete        bool      `json:"complete"`
}

// Selector picks the authorization: by authorization id, or by run id / decision id (resolved through recorded evidence).
type Selector struct {
	AuthorizationID string
	DecisionID      string
	RunID           string
}

// Build assembles the chain(s). It returns one Result per matching authorization; none matching is an error.
func Build(s *store.Store, sel Selector) ([]Result, error) {
	if sel == (Selector{}) {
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
		out = append(out, one(s, id))
	}
	return out, nil
}

func one(s *store.Store, authID string) Result {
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
	for _, sp := range receipts {
		r.Elements = append(r.Elements,
			Element{Kind: Run, ID: sp.RunID + "/" + sp.AttemptID, Detail: map[string]string{"trace_id": sp.TraceID, "started_at": sp.StartTime.Format(time.RFC3339Nano), "finished_at": sp.EndTime.Format(time.RFC3339Nano), "duration_ms": fmt.Sprint(sp.DurationMs), "status": sp.Status, "aborted": sp.Aborted}},
			Element{Kind: Receipt, ID: sp.ReceiptDigest, Evidence: sp.ReceiptDigest, Detail: map[string]string{"artifact_digest": sp.ArtifactDigest, "result": sp.Attributes["result"], "signature": "verified at ingest"}})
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
	}
	r.Complete = len(r.Missing) == 0 && len(r.Problems) == 0
	return r
}
