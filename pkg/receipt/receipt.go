// Package receipt verifies skrun execution receipts.
//
// Contract pinned to skrun origin/main internal/receipt/receipt.go (schema_version "1.0.0"): the receipt is a JSON object; its
// signature is Ed25519 over json.Marshal of the receipt struct with signature and signature_algorithm cleared, hex encoded in
// "signature", with "signature_algorithm": "ed25519". The struct below is a field-for-field copy (same order, same omitempty) because
// the signed bytes are the re-marshalled struct, not the received text. A receipt with a field this copy does not know is therefore
// refused (it cannot be verified faithfully); when skrun changes the schema this file must be updated together with its golden test.
package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const SchemaVersion = "1.0.0"

type DeniedAction struct {
	Type   string `json:"type"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

type WorkloadIdentity struct {
	HostID           string `json:"host_id,omitempty"`
	BinaryVersion    string `json:"binary_version,omitempty"`
	Platform         string `json:"platform,omitempty"`
	IsolationBackend string `json:"isolation_backend,omitempty"`
}

type ResourceUsage struct {
	StdoutBytes int64 `json:"stdout_bytes"`
	StderrBytes int64 `json:"stderr_bytes"`
	DurationMS  int64 `json:"duration_ms"`
}

type Receipt struct {
	SchemaVersion      string            `json:"schema_version"`
	ExecutionID        string            `json:"execution_id"`
	ArtifactDigest     string            `json:"artifact_digest"`
	DecisionID         string            `json:"decision_id,omitempty"`
	AuthorizationID    string            `json:"authorization_id,omitempty"`
	RunID              string            `json:"run_id,omitempty"`
	AttemptID          string            `json:"attempt_id,omitempty"`
	Aborted            string            `json:"aborted,omitempty"`
	PolicyDigest       string            `json:"policy_digest"`
	WorkloadIdentity   *WorkloadIdentity `json:"workload_identity,omitempty"`
	IsolationBackend   string            `json:"isolation_backend"`
	StartedAt          time.Time         `json:"started_at"`
	FinishedAt         time.Time         `json:"finished_at"`
	Result             string            `json:"result"`
	ExitCode           int               `json:"exit_code"`
	TimedOut           bool              `json:"timed_out"`
	OutputTruncated    bool              `json:"output_truncated"`
	Stdout             string            `json:"stdout,omitempty"`
	Stderr             string            `json:"stderr,omitempty"`
	StdoutDigest       string            `json:"stdout_digest,omitempty"`
	StderrDigest       string            `json:"stderr_digest,omitempty"`
	ResourceUsage      *ResourceUsage    `json:"resource_usage,omitempty"`
	DeniedActions      []DeniedAction    `json:"denied_actions"`
	Error              string            `json:"error,omitempty"`
	Signature          string            `json:"signature,omitempty"`
	SignatureAlgorithm string            `json:"signature_algorithm,omitempty"`
}

// CanonicalBytes are the bytes skrun signs.
func (r Receipt) CanonicalBytes() ([]byte, error) {
	clone := r
	clone.Signature = ""
	clone.SignatureAlgorithm = ""
	return json.Marshal(clone)
}

// Digest is "sha256:<hex>" over the canonical bytes (signature excluded), the identity of the receipt.
func (r Receipt) Digest() (string, error) {
	b, err := r.CanonicalBytes()
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:]), nil
}

// Parse decodes a receipt strictly (unknown members and trailing data are refused).
func Parse(raw []byte) (*Receipt, error) {
	if len(raw) > 4<<20 {
		return nil, errors.New("receipt larger than 4 MiB")
	}
	var r Receipt
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("receipt: %w", err)
	}
	if dec.More() {
		return nil, errors.New("receipt: trailing data")
	}
	return &r, nil
}

// Verify checks the Ed25519 signature against every trusted key; an unsigned receipt, another algorithm or no match is an error.
func (r Receipt) Verify(keys []ed25519.PublicKey) error {
	if r.Signature == "" {
		return errors.New("receipt is not signed")
	}
	if r.SignatureAlgorithm != "ed25519" {
		return fmt.Errorf("unsupported signature algorithm %q", r.SignatureAlgorithm)
	}
	if len(keys) == 0 {
		return errors.New("no trusted receipt keys configured")
	}
	sig, err := hex.DecodeString(r.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid signature encoding")
	}
	data, err := r.CanonicalBytes()
	if err != nil {
		return err
	}
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, data, sig) {
			return nil
		}
	}
	return errors.New("receipt signature verification failed")
}

// LoadKeys reads trusted receipt public keys: one hex-encoded Ed25519 public key per line ('#' comments allowed).
func LoadKeys(path string) ([]ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseKeys(string(raw))
}

func ParseKeys(s string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		b, err := hex.DecodeString(line)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, errors.New("keys: each line must be a 32-byte Ed25519 public key in hex")
		}
		keys = append(keys, ed25519.PublicKey(b))
	}
	if len(keys) == 0 {
		return nil, errors.New("keys: no keys found")
	}
	return keys, nil
}
