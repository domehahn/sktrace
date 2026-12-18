// Package testkit builds signed skrun receipts and skgate envelopes for tests.
package testkit

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/domehahn/sktrace/pkg/receipt"
)

func Digest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

type Signer struct {
	Priv ed25519.PrivateKey
	Pub  ed25519.PublicKey
}

func NewSigner() *Signer {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &Signer{Priv: priv, Pub: pub}
}

func (s *Signer) PubHex() string { return hex.EncodeToString(s.Pub) }

func (s *Signer) KeyID() string {
	h := sha256.Sum256(s.Pub)
	return "sha256:" + hex.EncodeToString(h[:])
}

var T0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// Receipt returns a valid unsigned receipt for the standard test run.
func Receipt() receipt.Receipt {
	return receipt.Receipt{
		SchemaVersion: receipt.SchemaVersion, ExecutionID: "exec-1", ArtifactDigest: Digest("a"), DecisionID: "dec-1", AuthorizationID: "auth-1",
		RunID: "run-1", AttemptID: "att-1", PolicyDigest: Digest("b"), IsolationBackend: "bubblewrap",
		StartedAt: T0.Add(time.Minute), FinishedAt: T0.Add(time.Minute + 2500*time.Millisecond), Result: "SUCCESS",
		DeniedActions: []receipt.DeniedAction{},
	}
}

// SignReceipt signs exactly like skrun's receipt.Sign and returns the JSON.
func (s *Signer) SignReceipt(r receipt.Receipt) []byte {
	data, _ := r.CanonicalBytes()
	r.SignatureAlgorithm = "ed25519"
	r.Signature = hex.EncodeToString(ed25519.Sign(s.Priv, data))
	b, _ := json.Marshal(r)
	return b
}

func pae(t string, p []byte) []byte {
	return append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(t), t, len(p))), p...)
}

// Envelope signs payload JSON as a DSSE envelope of the given type.
func (s *Signer) Envelope(payloadType string, payload []byte) []byte {
	sig := ed25519.Sign(s.Priv, pae(payloadType, payload))
	b, _ := json.Marshal(map[string]any{"payloadType": payloadType, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{"keyid": s.KeyID(), "sig": base64.StdEncoding.EncodeToString(sig)}}})
	return b
}

// Decision / Authorization payloads for the standard run (issued 10 minutes before T0+1min, valid 1h).
func (s *Signer) DecisionPayload() map[string]any {
	return map[string]any{"schema_version": "skgate.decision/v1", "decision_id": "dec-1", "decision": "ALLOW", "environment": "prod", "audience": "skrun",
		"artifact_digest": Digest("a"), "package_digest": Digest("d"), "policy_name": "p", "policy_digest": Digest("b"),
		"issued_at": T0.Add(-10 * time.Minute).Format(time.RFC3339), "expires_at": T0.Add(time.Hour).Format(time.RFC3339), "issued_by": "skgate", "key_id": s.KeyID()}
}

func (s *Signer) AuthorizationPayload() map[string]any {
	return map[string]any{"schema_version": "skgate.execution-authorization/v1", "authorization_id": "auth-1", "decision_id": "dec-1", "audience": "skrun",
		"environment": "prod", "artifact_digest": Digest("a"), "package_digest": Digest("d"), "policy_digest": Digest("b"), "run_id": "run-1",
		"commands": []string{"run.sh"}, "max_uses": 1, "issued_at": T0.Format(time.RFC3339), "expires_at": T0.Add(30 * time.Minute).Format(time.RFC3339), "issued_by": "skgate", "key_id": s.KeyID()}
}

func J(v any) []byte { b, _ := json.Marshal(v); return b }

// TraceParent is the W3C traceparent of the standard v2 run.
const TraceParent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

// AttemptID is the attempt of the standard v2 run (skrun attempt ids are 16-128 characters).
const AttemptID = "attempt-0123456789abcdef"

// ReceiptV2 returns a valid v2 payload (key_id set to s) for the standard run: decision dec-1, authorization auth-1, run run-1, tree digest
// Digest("a"), package digest Digest("d"), environment prod, tenant default.
func (s *Signer) ReceiptV2() receipt.ReceiptV2 {
	return receipt.ReceiptV2{
		SchemaVersion: receipt.SchemaVersionV2, ExecutionID: "exec-0123456789abcdef", KeyID: s.KeyID(), PackageDigest: Digest("d"), TreeDigest: Digest("a"),
		DecisionID: "dec-1", AuthorizationID: "auth-1", RunID: "run-1", AttemptID: AttemptID, Environment: "prod", Tenant: "default",
		TraceParent: TraceParent, PolicyDigest: Digest("b"), IsolationBackend: "linux-bubblewrap",
		StartedAt: receipt.FormatTime(T0.Add(time.Minute)), FinishedAt: receipt.FormatTime(T0.Add(time.Minute + 2500*time.Millisecond)),
		Result: receipt.ResultSuccess, StdoutDigest: Digest("e"), StderrDigest: Digest("f"),
		ResourceUsage: &receipt.ResourceUsageV2{DurationMS: 2500}, DeniedActions: []receipt.DeniedAction{},
		WorkloadIdentity: &receipt.WorkloadIdentityV2{HostID: "runner-a", BinaryVersion: "skrun test", Platform: "linux/amd64"},
	}
}

// SignPayloadV2 signs raw payload bytes as a v2 receipt envelope with the given keyid (no validation: tests build invalid receipts with it).
func (s *Signer) SignPayloadV2(payload []byte, keyID string) []byte {
	sig := ed25519.Sign(s.Priv, receipt.PAEV2(payload))
	b, _ := json.Marshal(receipt.Envelope{PayloadType: receipt.PayloadTypeV2, Payload: base64.StdEncoding.EncodeToString(payload),
		Signatures: []receipt.EnvelopeSig{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}}})
	return b
}

// SignReceiptV2 signs r exactly like skrun's receipt.SignV2 (json.Marshal of the struct, DSSE over PAE, keyid = key_id).
func (s *Signer) SignReceiptV2(r receipt.ReceiptV2) []byte {
	p, _ := json.Marshal(r)
	return s.SignPayloadV2(p, r.KeyID)
}

// VerifyKey is s as a trusted receipt key without a window.
func (s *Signer) VerifyKey() receipt.VerifyKey {
	return receipt.VerifyKey{KeyID: s.KeyID(), Public: s.Pub}
}

// ConsumptionPayload is skgate's signed consumption of the standard run's attempt.
func (s *Signer) ConsumptionPayload() map[string]any {
	return map[string]any{"schema_version": "skgate.consumption/v1", "authorization_id": "auth-1", "decision_id": "dec-1", "run_id": "run-1",
		"attempt_id": AttemptID, "artifact_digest": Digest("d"), "environment": "prod", "use_number": 1, "max_uses": 1, "replay": false,
		"consumed_at": T0.Add(30 * time.Second).Format(time.RFC3339), "issued_at": T0.Add(30 * time.Second).Format(time.RFC3339), "issued_by": "skgate", "key_id": s.KeyID()}
}

// SignerFromSeed is a signer with a fixed key (for published example keys only).
func SignerFromSeed(seed []byte) *Signer {
	priv := ed25519.NewKeyFromSeed(seed)
	return &Signer{Priv: priv, Pub: priv.Public().(ed25519.PublicKey)}
}
