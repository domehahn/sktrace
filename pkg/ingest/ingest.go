// Package ingest turns a signature-verified skrun receipt into a span. Spans are derived, never reported: every time, identifier and
// outcome in the span comes from the signed receipt. An unsigned, wrongly signed, incomplete or malformed receipt is refused.
package ingest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/domehahn/sktrace/pkg/receipt"
	"github.com/domehahn/sktrace/pkg/trace"
)

// Options of an ingest. Environment and tenant are deliberately not options: they are not in the receipt and a caller-supplied value
// would not be evidence; the chain reports them from the signed skgate authorization. TraceParent is an optional W3C traceparent supplied by whoever started the run; without it the trace id is
// derived deterministically from the correlation keys so re-ingesting the same receipt can never fork a trace.
type Options struct {
	TraceParent string
}

func isDigest(v string) bool {
	if len(v) != 71 || v[:7] != "sha256:" {
		return false
	}
	b, err := hex.DecodeString(v[7:])
	return err == nil && hex.EncodeToString(b) == v[7:]
}

// Receipt verifies raw (a JSON skrun receipt) against keys and returns the derived span.
func Receipt(raw []byte, keys []ed25519.PublicKey, o Options) (*trace.Span, error) {
	r, err := receipt.Parse(raw)
	if err != nil {
		return nil, err
	}
	if r.SchemaVersion != receipt.SchemaVersion {
		return nil, fmt.Errorf("receipt schema_version %q is not %s", r.SchemaVersion, receipt.SchemaVersion)
	}
	if err := r.Verify(keys); err != nil {
		return nil, err
	}
	// The correlation contract: a receipt that cannot be tied to a decision, an authorization, a run and an attempt is not
	// evidence of an authorized execution, whatever its signature says.
	for name, v := range map[string]string{"decision_id": r.DecisionID, "authorization_id": r.AuthorizationID, "run_id": r.RunID, "attempt_id": r.AttemptID} {
		if v == "" {
			return nil, fmt.Errorf("receipt has no %s: it does not belong to an authorized execution and is refused", name)
		}
	}
	if !isDigest(r.ArtifactDigest) || !isDigest(r.PolicyDigest) {
		return nil, errors.New("receipt artifact_digest and policy_digest must be sha256:<64 hex>")
	}
	if r.FinishedAt.Before(r.StartedAt) || r.StartedAt.IsZero() {
		return nil, errors.New("receipt times are invalid")
	}
	rd, err := r.Digest()
	if err != nil {
		return nil, err
	}
	traceID, parent := derivedTraceID(r), ""
	if o.TraceParent != "" {
		if traceID, parent, err = trace.ParseTraceParent(o.TraceParent); err != nil {
			return nil, err
		}
	}
	sum := sha256.Sum256([]byte(rd))
	spanID := hex.EncodeToString(sum[:8])
	if !trace.ValidSpanID(spanID) {
		spanID = hex.EncodeToString(sum[8:16])
	}
	status := "OK"
	if r.Result != "SUCCESS" || r.ExitCode != 0 || r.TimedOut || r.Aborted != "" || r.Error != "" {
		status = "ERROR"
	}
	sp := &trace.Span{
		TraceID: traceID, SpanID: spanID, ParentSpanID: parent, SkillDigest: r.ArtifactDigest, Name: "skill.execution", Kind: trace.SpanKindSandbox,
		StartTime: r.StartedAt.UTC(), EndTime: r.FinishedAt.UTC(), DurationMs: trace.MeasuredMs(r.StartedAt, r.FinishedAt), Status: status,
		Source: trace.SourceReceipt, Unverified: false,
		Correlation: trace.Correlation{DecisionID: r.DecisionID, AuthorizationID: r.AuthorizationID, RunID: r.RunID, AttemptID: r.AttemptID,
			ArtifactDigest: r.ArtifactDigest, PolicyDigest: r.PolicyDigest, ReceiptDigest: rd, Aborted: truncate(r.Aborted, 200)},
		// Only outcome facts are copied: never stdout, stderr, denied-action values or the error text (they can carry content).
		Attributes: map[string]string{
			"execution_id":      r.ExecutionID,
			"isolation_backend": r.IsolationBackend,
			"result":            r.Result,
			"exit_code":         fmt.Sprint(r.ExitCode),
			"timed_out":         fmt.Sprint(r.TimedOut),
			"truncated":         fmt.Sprint(r.OutputTruncated),
			"denied_actions":    fmt.Sprint(len(r.DeniedActions)),
			"receipt.schema":    r.SchemaVersion,
		},
	}
	if r.Error != "" {
		sp.ErrorMessage = "execution reported an error (see the receipt)"
	}
	if r.Aborted != "" {
		sp.Events = append(sp.Events, trace.Event{Name: "aborted", Timestamp: r.FinishedAt.UTC(), Attributes: map[string]string{"reason": truncate(r.Aborted, 120)}})
	}
	for _, d := range r.DeniedActions {
		sp.Events = append(sp.Events, trace.Event{Name: "denied_action", Timestamp: r.FinishedAt.UTC(), Attributes: map[string]string{"type": truncate(d.Type, 64)}})
	}
	return sp, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// derivedTraceID is stable for one (authorization, run, attempt) and never all zero.
func derivedTraceID(r *receipt.Receipt) string {
	sum := sha256.Sum256([]byte("sktrace.trace.v1\x00" + r.AuthorizationID + "\x00" + r.RunID + "\x00" + r.AttemptID))
	return hex.EncodeToString(sum[:16])
}
