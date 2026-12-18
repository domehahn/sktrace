package receipt

// Receipt v2 (skrun decision D2; skillspec schemas/skrun-receipt-v2.schema.json and docs/payload-types.md §4).
//
// Contract pinned to skrun internal/receipt/v2.go (branch claude/project-thread-pkcvpa, a2ad93e9): a DSSE envelope with payloadType
// application/vnd.skrun.receipt.v2+json and exactly one Ed25519 signature over PAE(payloadType, payload) by a receipt-signer key. VerifyV2 refuses
// exactly what skrun's VerifyV2 refuses, in the same order, and additionally validates the payload against the vendored skillspec schema
// (schema.go). Unlike v1, the signed bytes are the received payload bytes; nothing is re-marshalled.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	PayloadTypeV2   = "application/vnd.skrun.receipt.v2+json"
	SchemaVersionV2 = "skrun.receipt/v2"

	// ModeEvaluation marks a receipt of `skrun exec --evaluation`; such a receipt is never proof of a production execution.
	ModeEvaluation = "evaluation"

	ResultSuccess  = "SUCCESS"
	ResultFailed   = "FAILED"
	ResultTimedOut = "TIMED_OUT"
	ResultAborted  = "ABORTED"
	ResultDenied   = "DENIED"

	AbortRevoked            = "revoked"
	AbortQuarantined        = "quarantined"
	AbortRecheckFailed      = "recheck_failed"
	AbortRecheckUnavailable = "recheck_unavailable"
	AbortSignal             = "signal"

	maxEnvelopeBytes = 1 << 20
)

// TimeFormat is RFC 3339 in UTC with at most nanosecond fractions, as the schema requires.
const TimeFormat = "2006-01-02T15:04:05.999999999Z"

// FormatTime formats t for a v2 receipt.
func FormatTime(t time.Time) string { return t.UTC().Format(TimeFormat) }

type ResourceUsageV2 struct {
	DurationMS   int64 `json:"duration_ms"`
	StdoutBytes  int64 `json:"stdout_bytes"`
	StderrBytes  int64 `json:"stderr_bytes"`
	CPUMS        int64 `json:"cpu_ms,omitempty"`
	PeakMemoryKB int64 `json:"peak_memory_kb,omitempty"`
	PeakPIDs     int64 `json:"peak_pids,omitempty"`
}

type WorkloadIdentityV2 struct {
	HostID        string `json:"host_id,omitempty"`
	BinaryVersion string `json:"binary_version,omitempty"`
	Platform      string `json:"platform,omitempty"`
}

// ReceiptV2 is the signed payload; a field-for-field copy of skrun's ReceiptV2 (the skillspec schema forbids unknown members).
type ReceiptV2 struct {
	SchemaVersion                 string              `json:"schema_version"`
	ExecutionID                   string              `json:"execution_id"`
	KeyID                         string              `json:"key_id"`
	PackageDigest                 string              `json:"package_digest"`
	TreeDigest                    string              `json:"tree_digest"`
	DecisionID                    string              `json:"decision_id"`
	AuthorizationID               string              `json:"authorization_id,omitempty"`
	RunID                         string              `json:"run_id,omitempty"`
	AttemptID                     string              `json:"attempt_id,omitempty"`
	Environment                   string              `json:"environment"`
	Tenant                        string              `json:"tenant"`
	TraceParent                   string              `json:"trace_parent"`
	PolicyDigest                  string              `json:"policy_digest"`
	IsolationBackend              string              `json:"isolation_backend"`
	Mode                          string              `json:"mode,omitempty"`
	EvaluationAuthorizationID     string              `json:"evaluation_authorization_id,omitempty"`
	EvaluationAuthorizationDigest string              `json:"evaluation_authorization_digest,omitempty"`
	StartedAt                     string              `json:"started_at"`
	FinishedAt                    string              `json:"finished_at"`
	AbortedAt                     string              `json:"aborted_at,omitempty"`
	AbortReason                   string              `json:"abort_reason,omitempty"`
	Result                        string              `json:"result"`
	ExitCode                      int                 `json:"exit_code"`
	TimedOut                      bool                `json:"timed_out"`
	OutputTruncated               bool                `json:"output_truncated"`
	StdoutDigest                  string              `json:"stdout_digest,omitempty"`
	StderrDigest                  string              `json:"stderr_digest,omitempty"`
	ResourceUsage                 *ResourceUsageV2    `json:"resource_usage,omitempty"`
	DeniedActions                 []DeniedAction      `json:"denied_actions"`
	WorkloadIdentity              *WorkloadIdentityV2 `json:"workload_identity,omitempty"`
	ExecutableSHA256              string              `json:"executable_sha256,omitempty"`
}

// Envelope is the DSSE envelope of a v2 receipt.
type Envelope struct {
	PayloadType string        `json:"payloadType"`
	Payload     string        `json:"payload"`
	Signatures  []EnvelopeSig `json:"signatures"`
}

type EnvelopeSig struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

var (
	reDigest      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	reID          = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	reExecutionID = regexp.MustCompile(`^[A-Za-z0-9._:-]{16,128}$`)
	reScope       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	reTime        = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$`)
	reTraceParent = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$`)
)

// ValidTraceParent reports whether s is a W3C traceparent the schema accepts (version 00, non-zero trace and parent ids, lowercase hex).
func ValidTraceParent(s string) bool {
	m := reTraceParent.FindStringSubmatch(s)
	return m != nil && m[1] != strings.Repeat("0", 32) && m[2] != strings.Repeat("0", 16)
}

// ValidScope reports whether s is a valid environment or tenant name of a v2 receipt.
func ValidScope(s string) bool { return reScope.MatchString(s) }

// KeyIDOf is skgate's and skrun's key id convention: "sha256:" + hex(sha256(raw public key)).
func KeyIDOf(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Validate checks every constraint of the skillspec schema (types are given by the struct). Same checks as skrun's ReceiptV2.Validate.
func (r ReceiptV2) Validate() error {
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if r.SchemaVersion != SchemaVersionV2 {
		bad("schema_version must be %q", SchemaVersionV2)
	}
	if !reExecutionID.MatchString(r.ExecutionID) {
		bad("execution_id is malformed")
	}
	if l := len(r.KeyID); l < 1 || l > 256 {
		bad("key_id is missing or too long")
	}
	for _, f := range [][2]string{{"package_digest", r.PackageDigest}, {"tree_digest", r.TreeDigest}, {"policy_digest", r.PolicyDigest}} {
		if !reDigest.MatchString(f[1]) {
			bad("%s is not sha256:<64 lowercase hex>", f[0])
		}
	}
	for _, f := range [][2]string{{"stdout_digest", r.StdoutDigest}, {"stderr_digest", r.StderrDigest}, {"executable_sha256", r.ExecutableSHA256}, {"evaluation_authorization_digest", r.EvaluationAuthorizationDigest}} {
		if f[1] != "" && !reDigest.MatchString(f[1]) {
			bad("%s is not sha256:<64 lowercase hex>", f[0])
		}
	}
	if !reID.MatchString(r.DecisionID) {
		bad("decision_id is malformed")
	}
	for _, f := range [][2]string{{"authorization_id", r.AuthorizationID}, {"run_id", r.RunID}, {"attempt_id", r.AttemptID}, {"evaluation_authorization_id", r.EvaluationAuthorizationID}} {
		if f[1] != "" && !reID.MatchString(f[1]) {
			bad("%s is malformed", f[0])
		}
	}
	if !ValidScope(r.Environment) {
		bad("environment is malformed")
	}
	if !ValidScope(r.Tenant) {
		bad("tenant is malformed")
	}
	if !ValidTraceParent(r.TraceParent) {
		bad("trace_parent is not a W3C traceparent")
	}
	if l := len(r.IsolationBackend); l < 1 || l > 64 {
		bad("isolation_backend must have 1 to 64 characters")
	}
	for _, f := range [][2]string{{"started_at", r.StartedAt}, {"finished_at", r.FinishedAt}, {"aborted_at", r.AbortedAt}} {
		if (f[1] != "" || f[0] != "aborted_at") && !reTime.MatchString(f[1]) {
			bad("%s is not RFC 3339 UTC", f[0])
		}
	}
	switch r.AbortReason {
	case "", AbortRevoked, AbortQuarantined, AbortRecheckFailed, AbortRecheckUnavailable, AbortSignal:
	default:
		bad("abort_reason is not in the vocabulary")
	}
	switch r.Result {
	case ResultSuccess, ResultFailed, ResultTimedOut, ResultAborted, ResultDenied:
	default:
		bad("result is not in the vocabulary")
	}
	if r.ExitCode < -1 || r.ExitCode > 255 {
		bad("exit_code %d is out of range", r.ExitCode)
	}
	if r.DeniedActions == nil {
		bad("denied_actions is required")
	}
	for i, d := range r.DeniedActions {
		if len(d.Type) > 64 || len(d.Value) > 1024 || len(d.Reason) > 256 {
			bad("denied_actions[%d] is too long", i)
		}
	}
	if u := r.ResourceUsage; u != nil && (u.DurationMS < 0 || u.StdoutBytes < 0 || u.StderrBytes < 0 || u.CPUMS < 0 || u.PeakMemoryKB < 0 || u.PeakPIDs < 0) {
		bad("resource_usage has a negative value")
	}
	if w := r.WorkloadIdentity; w != nil && (len(w.HostID) > 256 || len(w.BinaryVersion) > 128 || len(w.Platform) > 64) {
		bad("workload_identity member too long")
	}
	// relations (the schema's allOf)
	if r.Result == ResultAborted && (r.AbortedAt == "" || r.AbortReason == "") || r.Result != ResultAborted && (r.AbortedAt != "" || r.AbortReason != "") {
		bad("result ABORTED and aborted_at/abort_reason go together")
	}
	if (r.Result == ResultTimedOut) != r.TimedOut {
		bad("result TIMED_OUT and timed_out go together")
	}
	if r.Result == ResultSuccess && r.ExitCode != 0 {
		bad("result SUCCESS means exit_code 0")
	}
	if r.Mode != "" {
		if r.Mode != ModeEvaluation {
			bad("mode must be %q or absent", ModeEvaluation)
		}
		if r.EvaluationAuthorizationID == "" || r.EvaluationAuthorizationDigest == "" {
			bad("an evaluation receipt names its evaluation authorization")
		}
	} else {
		if r.AuthorizationID == "" {
			bad("a production receipt names its execution authorization")
		}
		if r.EvaluationAuthorizationID != "" || r.EvaluationAuthorizationDigest != "" {
			bad("a production receipt carries no evaluation authorization")
		}
	}
	if len(errs) > 0 {
		return errors.New("receipt v2: " + strings.Join(errs, "; "))
	}
	return nil
}

// PAEV2 is the DSSE pre-authentication encoding a v2 receipt signature covers.
func PAEV2(payload []byte) []byte {
	return append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(PayloadTypeV2), PayloadTypeV2, len(payload))), payload...)
}

// VerifyKey is one trusted receipt-signer key with its validity window.
type VerifyKey struct {
	KeyID     string
	Public    ed25519.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
	Revoked   bool
}

// ActiveAt reports whether the key may vouch for a statement made at t (not revoked, inside its window).
func (k VerifyKey) ActiveAt(t time.Time) bool {
	return !k.Revoked && (k.NotBefore.IsZero() || !t.Before(k.NotBefore)) && (k.NotAfter.IsZero() || !t.After(k.NotAfter))
}

// IsEnvelope reports whether a receipt document is a DSSE envelope (v2) rather than a v1 receipt.
func IsEnvelope(doc []byte) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(doc, &m) != nil {
		return false
	}
	_, ok := m["payloadType"]
	return ok
}

// VerifiedV2 is a verified v2 receipt and the facts a consumer needs to identify it.
type VerifiedV2 struct {
	Receipt ReceiptV2
	// Payload are the signed payload bytes; PayloadDigest is "sha256:<hex>" over them (the receipt's identity, independent of envelope layout).
	Payload       []byte
	PayloadDigest string
	// KeyID is the trusted key that verified the signature.
	KeyID string
}

// VerifyV2 verifies a v2 receipt envelope like skrun's VerifyV2: payloadType first, exactly one signature, the key selected by keyid among the
// trusted keys (never by trying every key), the signature over PAE of the received payload bytes, a strict parse (unknown and duplicate members
// refused), key_id equal to the signature keyid, every schema constraint, and the key valid at finished_at. On top of skrun, the payload is
// validated against the vendored skillspec schema.
func VerifyV2(doc []byte, keys []VerifyKey) (*VerifiedV2, error) {
	if len(doc) > maxEnvelopeBytes {
		return nil, errors.New("receipt envelope is too large")
	}
	if err := rejectDuplicateMembers(doc); err != nil {
		return nil, err
	}
	var env Envelope
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("receipt envelope: %w", err)
	}
	if dec.More() {
		return nil, errors.New("receipt envelope: trailing data")
	}
	if env.PayloadType != PayloadTypeV2 {
		return nil, fmt.Errorf("payloadType %q is not %q", env.PayloadType, PayloadTypeV2)
	}
	if len(env.Signatures) != 1 {
		return nil, errors.New("a receipt carries exactly one signature")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil || len(raw) == 0 {
		return nil, errors.New("payload is not canonical base64")
	}
	s := env.Signatures[0]
	sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("malformed signature")
	}
	var key *VerifyKey
	for i := range keys {
		if keys[i].KeyID == s.KeyID {
			key = &keys[i]
			break
		}
	}
	if key == nil || s.KeyID == "" {
		return nil, fmt.Errorf("receipt is signed by key %q, which is not a trusted receipt key", truncate(s.KeyID, 80))
	}
	if len(key.Public) != ed25519.PublicKeySize {
		return nil, errors.New("trusted receipt key is malformed")
	}
	if !ed25519.Verify(key.Public, PAEV2(raw), sig) {
		return nil, errors.New("receipt signature verification failed")
	}
	if err := rejectDuplicateMembers(raw); err != nil {
		return nil, err
	}
	var r ReceiptV2
	pd := json.NewDecoder(bytes.NewReader(raw))
	pd.DisallowUnknownFields()
	if err := pd.Decode(&r); err != nil {
		return nil, fmt.Errorf("receipt payload: %w", err)
	}
	if pd.More() {
		return nil, errors.New("receipt payload: trailing data")
	}
	if r.KeyID != s.KeyID {
		return nil, errors.New("receipt key_id differs from the signature keyid")
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if err := ValidateV2Schema(raw); err != nil {
		return nil, err
	}
	fin, err := time.Parse(time.RFC3339Nano, r.FinishedAt)
	if err != nil {
		return nil, errors.New("finished_at is not RFC 3339")
	}
	if !key.ActiveAt(fin) {
		return nil, errors.New("the receipt key was revoked or outside its validity window at finished_at")
	}
	sum := sha256.Sum256(raw)
	return &VerifiedV2{Receipt: r, Payload: raw, PayloadDigest: "sha256:" + hex.EncodeToString(sum[:]), KeyID: key.KeyID}, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// rejectDuplicateMembers refuses a JSON document with two members of the same name in one object.
func rejectDuplicateMembers(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	var walk func(depth int) error
	walk = func(depth int) error {
		if depth > 64 {
			return errors.New("JSON nested too deeply")
		}
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		if d == '{' {
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k, _ := kt.(string)
				if seen[k] {
					return fmt.Errorf("duplicate member %q", truncate(k, 64))
				}
				seen[k] = true
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		} else {
			for dec.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token()
		return err
	}
	return walk(0)
}

// Key sets. A key file is either the existing format (one hex Ed25519 public key per line, '#' comments; each key gets key id KeyIDOf(pub) and
// no validity window) or skrun's / skgate's JSON key set {"keys":[{key_id, public_key_hex, not_before, not_after, revoked}]} with rotation
// windows. In the JSON form key_id must be the id of its public key.

type keySetEntry struct {
	KeyID     string `json:"key_id"`
	PublicHex string `json:"public_key_hex"`
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
	Revoked   bool   `json:"revoked,omitempty"`
}

// ParseKeySet reads a key file in either form.
func ParseKeySet(b []byte) ([]VerifyKey, error) {
	txt := strings.TrimSpace(string(b))
	if !strings.HasPrefix(txt, "{") {
		pubs, err := ParseKeys(txt)
		if err != nil {
			return nil, err
		}
		out := make([]VerifyKey, 0, len(pubs))
		for _, p := range pubs {
			out = append(out, VerifyKey{KeyID: KeyIDOf(p), Public: p})
		}
		return out, nil
	}
	if err := rejectDuplicateMembers([]byte(txt)); err != nil {
		return nil, fmt.Errorf("key set: %w", err)
	}
	var doc struct {
		Keys []keySetEntry `json:"keys"`
	}
	dec := json.NewDecoder(strings.NewReader(txt))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("key set: %w", err)
	}
	if dec.More() {
		return nil, errors.New("key set: trailing data")
	}
	if len(doc.Keys) == 0 || len(doc.Keys) > 32 {
		return nil, errors.New("key set must contain between 1 and 32 keys")
	}
	seen := map[string]bool{}
	var out []VerifyKey
	for i, k := range doc.Keys {
		raw, err := hex.DecodeString(k.PublicHex)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key set: key %d: public_key_hex must be a 32-byte Ed25519 key", i)
		}
		vk := VerifyKey{KeyID: k.KeyID, Public: ed25519.PublicKey(raw), Revoked: k.Revoked}
		if want := KeyIDOf(vk.Public); k.KeyID != want {
			return nil, fmt.Errorf("key set: key %d: key_id is not the id of its public key (%s)", i, want)
		}
		if seen[k.KeyID] {
			return nil, fmt.Errorf("key set: duplicate key %s", k.KeyID)
		}
		seen[k.KeyID] = true
		for _, f := range []struct {
			s string
			t *time.Time
		}{{k.NotBefore, &vk.NotBefore}, {k.NotAfter, &vk.NotAfter}} {
			if f.s == "" {
				continue
			}
			t, err := time.Parse(time.RFC3339, f.s)
			if err != nil {
				return nil, fmt.Errorf("key set: key %d: %q is not RFC 3339", i, truncate(f.s, 40))
			}
			*f.t = t
		}
		if !vk.NotBefore.IsZero() && !vk.NotAfter.IsZero() && !vk.NotAfter.After(vk.NotBefore) {
			return nil, fmt.Errorf("key set: key %d: not_after is not after not_before", i)
		}
		out = append(out, vk)
	}
	return out, nil
}

// LoadKeySet reads a key file (see ParseKeySet).
func LoadKeySet(path string) ([]VerifyKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseKeySet(raw)
}

// PublicKeysAt returns the raw public keys of the set that may vouch for a statement made at t. v1 receipts carry no key id, so a v1 receipt is
// verified against these (revoked keys and keys outside their window at the receipt's finished_at are left out).
func PublicKeysAt(keys []VerifyKey, t time.Time) []ed25519.PublicKey {
	var out []ed25519.PublicKey
	for _, k := range keys {
		if k.ActiveAt(t) {
			out = append(out, k.Public)
		}
	}
	return out
}
