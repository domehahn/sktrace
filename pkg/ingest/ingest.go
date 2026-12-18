// Package ingest turns a signature-verified skrun receipt into a span. Spans are derived, never reported: every time, identifier and
// outcome in the span comes from the signed receipt. An unsigned, wrongly signed, incomplete or malformed receipt is refused.
//
// Two receipt formats are accepted: v2 (DSSE, skrun.receipt/v2, ReceiptV2) and, for receipts issued before the cut-over, v1 (Receipt). AnyReceipt
// picks the verifier from the document.
package ingest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/domehahn/sktrace/pkg/receipt"
	"github.com/domehahn/sktrace/pkg/trace"
)

// Options of an ingest. Environment and tenant are deliberately not options: they are not in the receipt and a caller-supplied value
// would not be evidence; the chain reports them from the signed skgate authorization. TraceParent is an optional W3C traceparent supplied by whoever started the run; without it the trace id is
// derived deterministically from the correlation keys so re-ingesting the same receipt can never fork a trace.
type Options struct {
	TraceParent string
	// V1NotAfter, when set, is the v2 cut-over: a v1 receipt that finished after it is refused (skillspec docs/payload-types.md §3: v1 is
	// accepted only for receipts issued before the cut-over).
	V1NotAfter time.Time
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
	if !o.V1NotAfter.IsZero() && r.FinishedAt.After(o.V1NotAfter) {
		return nil, errors.New("v1 receipt finished after the v2 cut-over: only a signed v2 receipt is evidence of this execution")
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

// AnyReceipt verifies a receipt document of either format against the trusted receipt keys: a DSSE envelope as v2 (key selected by keyid,
// key valid at finished_at), anything else as v1 (against the keys valid at the receipt's finished_at; v1 has no key id).
func AnyReceipt(raw []byte, keys []receipt.VerifyKey, o Options) (*trace.Span, error) {
	if receipt.IsEnvelope(raw) {
		return ReceiptV2(raw, keys, o)
	}
	r, err := receipt.Parse(raw)
	if err != nil {
		return nil, err
	}
	pubs := receipt.PublicKeysAt(keys, r.FinishedAt)
	if len(pubs) == 0 {
		return nil, errors.New("no trusted receipt key was valid when this v1 receipt finished")
	}
	return Receipt(raw, pubs, o)
}

// ReceiptV2 verifies a v2 receipt envelope (receipt.VerifyV2: DSSE, payloadType, one signature, keyid = key_id, key window, strict parse,
// skillspec schema) and derives its span. The trace is the receipt's signed trace_parent: the span joins that trace as a child of the parent id.
// A caller-supplied traceparent that differs from the signed one is refused. An evaluation-mode receipt is refused: it is never evidence of a
// production execution.
func ReceiptV2(raw []byte, keys []receipt.VerifyKey, o Options) (*trace.Span, error) {
	v, err := receipt.VerifyV2(raw, keys)
	if err != nil {
		return nil, err
	}
	r := v.Receipt
	if r.Mode != "" {
		return nil, fmt.Errorf("receipt mode %q: not the receipt of a production execution", r.Mode)
	}
	for _, f := range [][2]string{{"decision_id", r.DecisionID}, {"authorization_id", r.AuthorizationID}, {"run_id", r.RunID}, {"attempt_id", r.AttemptID}} {
		if f[1] == "" {
			return nil, fmt.Errorf("receipt has no %s: it does not belong to an authorized execution and is refused", f[0])
		}
	}
	started, err1 := time.Parse(time.RFC3339Nano, r.StartedAt)
	finished, err2 := time.Parse(time.RFC3339Nano, r.FinishedAt)
	if err1 != nil || err2 != nil || finished.Before(started) {
		return nil, errors.New("receipt times are invalid")
	}
	traceID, parent, err := trace.ParseTraceParent(r.TraceParent)
	if err != nil {
		return nil, fmt.Errorf("receipt trace_parent: %w", err)
	}
	if o.TraceParent != "" && o.TraceParent != r.TraceParent {
		return nil, errors.New("--trace-parent differs from the trace_parent signed in the receipt")
	}
	rd := v.PayloadDigest
	sum := sha256.Sum256([]byte(rd))
	spanID := hex.EncodeToString(sum[:8])
	if !trace.ValidSpanID(spanID) {
		spanID = hex.EncodeToString(sum[8:16])
	}
	fileSum := sha256.Sum256(raw)
	status := "OK"
	if r.Result != receipt.ResultSuccess || r.ExitCode != 0 || r.TimedOut || r.AbortReason != "" {
		status = "ERROR"
	}
	sp := &trace.Span{
		TraceID: traceID, SpanID: spanID, ParentSpanID: parent, SkillDigest: r.TreeDigest, Name: "skill.execution", Kind: trace.SpanKindSandbox,
		StartTime: started.UTC(), EndTime: finished.UTC(), DurationMs: trace.MeasuredMs(started, finished), Status: status,
		Source: trace.SourceReceipt, Unverified: false,
		Correlation: trace.Correlation{DecisionID: r.DecisionID, AuthorizationID: r.AuthorizationID, RunID: r.RunID, AttemptID: r.AttemptID,
			ArtifactDigest: r.TreeDigest, PackageDigest: r.PackageDigest, PolicyDigest: r.PolicyDigest, Environment: r.Environment, Tenant: r.Tenant,
			ReceiptDigest: rd, Aborted: r.AbortReason},
		// Only outcome facts are copied: never denied-action values, and v2 carries no output at all.
		Attributes: map[string]string{
			"execution_id":        truncate(r.ExecutionID, 128),
			"isolation_backend":   r.IsolationBackend,
			"result":              r.Result,
			"exit_code":           fmt.Sprint(r.ExitCode),
			"timed_out":           fmt.Sprint(r.TimedOut),
			"truncated":           fmt.Sprint(r.OutputTruncated),
			"denied_actions":      fmt.Sprint(len(r.DeniedActions)),
			"receipt.schema":      r.SchemaVersion,
			"receipt.key_id":      truncate(v.KeyID, 128),
			"receipt.file_digest": "sha256:" + hex.EncodeToString(fileSum[:]),
		},
	}
	if r.Result != receipt.ResultSuccess {
		sp.ErrorMessage = "execution result " + r.Result
	}
	if r.AbortReason != "" {
		at, err := time.Parse(time.RFC3339Nano, r.AbortedAt)
		if err != nil {
			return nil, errors.New("receipt aborted_at is invalid")
		}
		sp.Events = append(sp.Events, trace.Event{Name: "aborted", Timestamp: at.UTC(), Attributes: map[string]string{"reason": r.AbortReason}})
	}
	for _, d := range r.DeniedActions {
		sp.Events = append(sp.Events, trace.Event{Name: "denied_action", Timestamp: finished.UTC(), Attributes: map[string]string{"type": truncate(d.Type, 64)}})
	}
	return sp, nil
}
