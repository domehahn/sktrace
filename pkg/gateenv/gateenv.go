// Package gateenv verifies skgate DSSE envelopes (admission decision, execution authorization and consumption) so they can be recorded as the
// first links of a chain. Verification is strict about the signature (Ed25519 over PAE(payloadType, payload), canonical base64, no
// duplicate members) and reads only the fields the chain needs; it is not a replacement for skgate's own enforcement.
package gateenv

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/domehahn/sktrace/pkg/store"
)

const (
	DecisionPayloadType      = "application/vnd.skgate.decision.v1+json"
	AuthorizationPayloadType = "application/vnd.skgate.execution-authorization.v1+json"
	// ConsumptionPayloadType is skgate's signed answer to POST /api/v1/execution-authorizations/{id}/consume: the attempt that spent a use.
	ConsumptionPayloadType = "application/vnd.skgate.consumption.v1+json"
)

type Envelope struct {
	Payload     string      `json:"payload"`
	PayloadType string      `json:"payloadType"`
	Signatures  []Signature `json:"signatures"`
}

type Signature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

func pae(t string, payload []byte) []byte {
	return append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(t), t, len(payload))), payload...)
}

func b64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("whitespace in base64")
	}
	return base64.StdEncoding.Strict().DecodeString(s)
}

type payload struct {
	SchemaVersion   string `json:"schema_version"`
	DecisionID      string `json:"decision_id"`
	Decision        string `json:"decision"`
	AuthorizationID string `json:"authorization_id"`
	Audience        string `json:"audience"`
	Environment     string `json:"environment"`
	Tenant          string `json:"tenant"`
	ArtifactDigest  string `json:"artifact_digest"`
	PackageDigest   string `json:"package_digest"`
	PolicyDigest    string `json:"policy_digest"`
	EvidenceDigest  string `json:"evidence_digest"`
	RunID           string `json:"run_id"`
	AttemptID       string `json:"attempt_id"`
	UseNumber       int    `json:"use_number"`
	MaxUses         int    `json:"max_uses"`
	ConsumedAt      string `json:"consumed_at"`
	IssuedAt        string `json:"issued_at"`
	ExpiresAt       string `json:"expires_at"`
	KeyID           string `json:"key_id"`
}

// Verify checks the envelope against the trusted skgate keys and returns the chain link it represents. now is used to refuse a
// signature made in the future; expiry is recorded, not enforced (a past run's authorization is expected to be expired).
func Verify(raw []byte, wantType string, keys []ed25519.PublicKey, now time.Time) (*store.Link, error) {
	if wantType != DecisionPayloadType && wantType != AuthorizationPayloadType && wantType != ConsumptionPayloadType {
		return nil, errors.New("unsupported payload type")
	}
	if len(raw) > 2<<20 {
		return nil, errors.New("envelope too large")
	}
	var env Envelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("envelope: %w", err)
	}
	if env.PayloadType != wantType {
		return nil, fmt.Errorf("payloadType %q, want %q", env.PayloadType, wantType)
	}
	if len(env.Signatures) == 0 || len(env.Signatures) > 16 || len(keys) == 0 {
		return nil, errors.New("no signature or no trusted skgate key")
	}
	body, err := b64(env.Payload)
	if err != nil {
		return nil, errors.New("payload is not canonical base64")
	}
	var signer ed25519.PublicKey
	msg := pae(wantType, body)
	for _, s := range env.Signatures {
		sig, err := b64(s.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		for _, k := range keys {
			if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, sig) {
				signer = k
			}
		}
		if signer != nil {
			break
		}
	}
	if signer == nil {
		return nil, errors.New("no valid signature from a trusted skgate key")
	}
	if err := noDuplicates(body); err != nil {
		return nil, err
	}
	var p payload
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	kid := sha256.Sum256(signer)
	if p.KeyID != "sha256:"+hex.EncodeToString(kid[:]) {
		return nil, errors.New("payload key_id does not name the signing key")
	}
	issued, err := time.Parse(time.RFC3339, p.IssuedAt)
	if err != nil || issued.After(now.Add(time.Minute)) {
		return nil, errors.New("issued_at is invalid or in the future")
	}
	digest := sha256.Sum256(body)
	l := &store.Link{DecisionID: p.DecisionID, ArtifactDigest: p.ArtifactDigest, PackageDigest: p.PackageDigest, Environment: p.Environment, Tenant: p.Tenant,
		EvidenceDigest: p.EvidenceDigest, IssuedAt: p.IssuedAt, ExpiresAt: p.ExpiresAt, SignerKeyID: p.KeyID, PayloadDigest: "sha256:" + hex.EncodeToString(digest[:])}
	switch wantType {
	case DecisionPayloadType:
		l.Type = store.LinkDecision
		if p.SchemaVersion != "skgate.decision/v1" || p.Decision != "ALLOW" {
			return nil, errors.New("not a skgate.decision/v1 ALLOW decision")
		}
	case AuthorizationPayloadType:
		l.Type = store.LinkAuthorization
		l.AuthorizationID, l.RunID = p.AuthorizationID, p.RunID
		if p.SchemaVersion != "skgate.execution-authorization/v1" {
			return nil, errors.New("not a skgate.execution-authorization/v1 payload")
		}
		if p.AuthorizationID == "" || p.RunID == "" {
			return nil, errors.New("authorization_id and run_id are required")
		}
	case ConsumptionPayloadType:
		l.Type = store.LinkConsumption
		l.AuthorizationID, l.RunID, l.AttemptID, l.UseNumber, l.ConsumedAt, l.ExpiresAt = p.AuthorizationID, p.RunID, p.AttemptID, p.UseNumber, p.ConsumedAt, ""
		if p.SchemaVersion != "skgate.consumption/v1" {
			return nil, errors.New("not a skgate.consumption/v1 payload")
		}
		if p.AuthorizationID == "" || p.RunID == "" || p.AttemptID == "" {
			return nil, errors.New("authorization_id, run_id and attempt_id are required")
		}
		if p.UseNumber < 1 || p.UseNumber > p.MaxUses {
			return nil, errors.New("use_number must be between 1 and max_uses")
		}
		if _, err := time.Parse(time.RFC3339, p.ConsumedAt); err != nil {
			return nil, errors.New("consumed_at is invalid")
		}
	}
	if p.DecisionID == "" || !store.ValidDigest(p.ArtifactDigest) {
		return nil, errors.New("decision_id and a sha256 artifact_digest are required")
	}
	return l, nil
}

func noDuplicates(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	return walk(dec)
}

func walk(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k := kt.(string)
			if seen[k] {
				return fmt.Errorf("payload has a duplicate member %q", k)
			}
			seen[k] = true
			if err := walk(dec); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walk(dec); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token()
	if err == io.EOF {
		return nil
	}
	return err
}
