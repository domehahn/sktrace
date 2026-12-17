package gateenv_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/sktrace/internal/testkit"
	"github.com/domehahn/sktrace/pkg/gateenv"
	"github.com/domehahn/sktrace/pkg/store"
)

var now = testkit.T0.Add(time.Hour)

func TestDecisionAndAuthorizationBecomeLinks(t *testing.T) {
	s := testkit.NewSigner()
	keys := []ed25519.PublicKey{s.Pub}
	d, err := gateenv.Verify(s.Envelope(gateenv.DecisionPayloadType, testkit.J(s.DecisionPayload())), gateenv.DecisionPayloadType, keys, now)
	if err != nil || d.Type != store.LinkDecision || d.DecisionID != "dec-1" || d.PackageDigest != testkit.Digest("d") || !store.ValidDigest(d.PayloadDigest) {
		t.Fatalf("%+v %v", d, err)
	}
	a, err := gateenv.Verify(s.Envelope(gateenv.AuthorizationPayloadType, testkit.J(s.AuthorizationPayload())), gateenv.AuthorizationPayloadType, keys, now)
	if err != nil || a.Type != store.LinkAuthorization || a.AuthorizationID != "auth-1" || a.RunID != "run-1" || a.DecisionID != "dec-1" {
		t.Fatalf("%+v %v", a, err)
	}
}

func TestRefusals(t *testing.T) {
	s, other := testkit.NewSigner(), testkit.NewSigner()
	keys := []ed25519.PublicKey{s.Pub}
	good := testkit.J(s.AuthorizationPayload())
	type c struct {
		name string
		raw  []byte
		pt   string
		keys []ed25519.PublicKey
	}
	mk := func(mut func(map[string]any)) []byte {
		p := s.AuthorizationPayload()
		mut(p)
		return s.Envelope(gateenv.AuthorizationPayloadType, testkit.J(p))
	}
	env := s.Envelope(gateenv.AuthorizationPayloadType, good)
	var parsed map[string]any
	_ = json.Unmarshal(env, &parsed)
	parsed["payloadType"] = gateenv.DecisionPayloadType
	relabelled, _ := json.Marshal(parsed)
	parsed["payloadType"] = gateenv.AuthorizationPayloadType
	parsed["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(good), "run-1", "run-X", 1)))
	swapped, _ := json.Marshal(parsed)
	cases := []c{
		{"untrusted signer", other.Envelope(gateenv.AuthorizationPayloadType, good), gateenv.AuthorizationPayloadType, keys},
		{"no keys", env, gateenv.AuthorizationPayloadType, nil},
		{"wrong payload type requested", env, gateenv.DecisionPayloadType, keys},
		{"relabelled envelope", relabelled, gateenv.DecisionPayloadType, keys},
		{"payload swapped after signing", swapped, gateenv.AuthorizationPayloadType, keys},
		{"unsupported type", env, "application/x", keys},
		{"duplicate member", s.Envelope(gateenv.AuthorizationPayloadType, []byte(strings.Replace(string(good), `"run_id":"run-1"`, `"run_id":"run-1","run_id":"run-2"`, 1))), gateenv.AuthorizationPayloadType, keys},
		{"key id of another key", mk(func(p map[string]any) { p["key_id"] = other.KeyID() }), gateenv.AuthorizationPayloadType, keys},
		{"issued in the future", mk(func(p map[string]any) { p["issued_at"] = now.Add(time.Hour).Format(time.RFC3339) }), gateenv.AuthorizationPayloadType, keys},
		{"bad issued_at", mk(func(p map[string]any) { p["issued_at"] = "x" }), gateenv.AuthorizationPayloadType, keys},
		{"wrong schema", mk(func(p map[string]any) { p["schema_version"] = "other" }), gateenv.AuthorizationPayloadType, keys},
		{"no run id", mk(func(p map[string]any) { p["run_id"] = "" }), gateenv.AuthorizationPayloadType, keys},
		{"no authorization id", mk(func(p map[string]any) { p["authorization_id"] = "" }), gateenv.AuthorizationPayloadType, keys},
		{"bad digest", mk(func(p map[string]any) { p["artifact_digest"] = "sha256:abc" }), gateenv.AuthorizationPayloadType, keys},
		{"no decision id", mk(func(p map[string]any) { p["decision_id"] = "" }), gateenv.AuthorizationPayloadType, keys},
		{"not json", []byte("x"), gateenv.AuthorizationPayloadType, keys},
		{"no signatures", []byte(`{"payloadType":"` + gateenv.AuthorizationPayloadType + `","payload":"e30=","signatures":[]}`), gateenv.AuthorizationPayloadType, keys},
		{"unknown envelope member", []byte(strings.Replace(string(env), "{", `{"x":1,`, 1)), gateenv.AuthorizationPayloadType, keys},
	}
	for _, c := range cases {
		if _, err := gateenv.Verify(c.raw, c.pt, c.keys, now); err == nil {
			t.Errorf("%s accepted", c.name)
		}
	}
	// a decision that is not ALLOW
	dp := s.DecisionPayload()
	dp["decision"] = "DENY"
	if _, err := gateenv.Verify(s.Envelope(gateenv.DecisionPayloadType, testkit.J(dp)), gateenv.DecisionPayloadType, keys, now); err == nil {
		t.Error("non-ALLOW decision accepted")
	}
	// non-canonical base64 (newline inside)
	var e2 map[string]any
	_ = json.Unmarshal(env, &e2)
	e2["payload"] = e2["payload"].(string)[:8] + "\n" + e2["payload"].(string)[8:]
	nc, _ := json.Marshal(e2)
	if _, err := gateenv.Verify(nc, gateenv.AuthorizationPayloadType, keys, now); err == nil {
		t.Error("whitespace in base64 accepted")
	}
	if _, err := gateenv.Verify(make([]byte, 3<<20), gateenv.AuthorizationPayloadType, keys, now); err == nil {
		t.Error("oversized envelope accepted")
	}
}

func TestExpiredAuthorizationIsStillValidEvidenceOfThePast(t *testing.T) {
	s := testkit.NewSigner()
	if _, err := gateenv.Verify(s.Envelope(gateenv.AuthorizationPayloadType, testkit.J(s.AuthorizationPayload())), gateenv.AuthorizationPayloadType, []ed25519.PublicKey{s.Pub}, now.Add(240*time.Hour)); err != nil {
		t.Fatalf("a past run's authorization is expected to be expired: %v", err)
	}
}
