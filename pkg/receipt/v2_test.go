package receipt_test

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlclark/regexp2"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/domehahn/sktrace/internal/testkit"
	"github.com/domehahn/sktrace/pkg/receipt"
)

// skillspec's published example receipt key (skillspec tests/test_contracts.py derives it from this public string). NEVER trust it outside tests.
func exampleKey() receipt.VerifyKey {
	seed := sha256.Sum256([]byte("skillspec example receipt key - NOT A SECRET, NEVER TRUST"))
	return receipt.VerifyKey{KeyID: "skrun-receipt-example-2026", Public: ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)}
}

// Every vendored skillspec file has the sha256 recorded in skillspec/PIN, and the embedded schema is that file.
func TestVendoredSkillspecPin(t *testing.T) {
	f, err := os.Open("skillspec/PIN")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var files []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if _, dst, ok := strings.Cut(line, "-> pkg/receipt/"); ok {
			files = append(files, strings.TrimSpace(dst))
			continue
		}
		if want, ok := strings.CutPrefix(line, "sha256 "); ok {
			if len(files) == 0 {
				t.Fatal("PIN: digest before file")
			}
			b, err := os.ReadFile(files[len(files)-1])
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(b)
			if hex.EncodeToString(sum[:]) != want {
				t.Errorf("%s does not match its pinned sha256", files[len(files)-1])
			}
		}
	}
	if len(files) != 4 {
		t.Fatalf("PIN lists %d files, want 4", len(files))
	}
	if !strings.Contains(mustRead(t, "skillspec/PIN"), receipt.SkillspecCommit) {
		t.Error("PIN does not name the pinned skillspec commit")
	}
	if !bytes.Equal(receipt.ReceiptV2Schema(), []byte(mustRead(t, "skillspec/skrun-receipt-v2.schema.json"))) {
		t.Error("embedded schema differs from the vendored file")
	}
	sum := sha256.Sum256(receipt.ReceiptV2Schema())
	if hex.EncodeToString(sum[:]) != receipt.ReceiptV2SchemaSHA256 {
		t.Error("embedded schema does not match ReceiptV2SchemaSHA256")
	}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type ecma struct{ re *regexp2.Regexp }

func (e ecma) MatchString(s string) bool { ok, err := e.re.MatchString(s); return err == nil && ok }
func (e ecma) String() string            { return e.re.String() }

func compileTestSchema(t *testing.T, file string) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.UseRegexpEngine(func(s string) (jsonschema.Regexp, error) {
		re, err := regexp2.Compile(s, regexp2.ECMAScript)
		return ecma{re}, err
	})
	c.AssertFormat()
	abs, _ := filepath.Abs(file)
	sch, err := c.Compile(abs)
	if err != nil {
		t.Fatal(err)
	}
	return sch
}

// The skillspec example envelope (signed by skillspec's published example key) verifies: same DSSE/PAE construction as skrun.
func TestSkillspecExampleV2Verifies(t *testing.T) {
	doc := []byte(mustRead(t, "testdata/skillspec/skrun-receipt-v2.dsse.json"))
	v, err := receipt.VerifyV2(doc, []receipt.VerifyKey{exampleKey()})
	if err != nil {
		t.Fatalf("the skillspec example does not verify: %v", err)
	}
	r := v.Receipt
	if r.Result != receipt.ResultAborted || r.AbortReason != receipt.AbortRevoked || r.DecisionID != "dec-01JF8Z6Q3W2V5K7M9N1P3R5T7X" ||
		r.TreeDigest != "sha256:0dc5d8a2fb332ca98a49a9d5ec09d1bf0c87a6e85a9c9ebac74e35ffdb6f45c8" || r.Tenant != "default" || v.KeyID != "skrun-receipt-example-2026" {
		t.Fatalf("%+v", r)
	}
	// the signed payload is the example payload document
	var a, b any
	_ = json.Unmarshal(v.Payload, &a)
	_ = json.Unmarshal([]byte(mustRead(t, "testdata/skillspec/skrun-receipt-v2.json")), &b)
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if !bytes.Equal(ja, jb) {
		t.Fatal("signed payload differs from examples/skrun-receipt-v2.json")
	}
	sum := sha256.Sum256(v.Payload)
	if v.PayloadDigest != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatal("payload digest")
	}
	// the example validates against both vendored schemas (independent compile of the files)
	ex, _ := jsonschema.UnmarshalJSON(strings.NewReader(mustRead(t, "testdata/skillspec/skrun-receipt-v2.json")))
	if err := compileTestSchema(t, "skillspec/skrun-receipt-v2.schema.json").Validate(ex); err != nil {
		t.Fatal(err)
	}
	ed, _ := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err := compileTestSchema(t, "testdata/skillspec/dsse-envelope.schema.json").Validate(ed); err != nil {
		t.Fatal(err)
	}
	// a different key with the same keyid does not verify it
	if _, err := receipt.VerifyV2(doc, []receipt.VerifyKey{{KeyID: "skrun-receipt-example-2026", Public: testkit.NewSigner().Pub}}); err == nil {
		t.Fatal("example verified under another key")
	}
}

func TestFreshV2VerifiesAndIsSchemaValid(t *testing.T) {
	s := testkit.NewSigner()
	doc := s.SignReceiptV2(s.ReceiptV2())
	v, err := receipt.VerifyV2(doc, []receipt.VerifyKey{s.VerifyKey()})
	if err != nil {
		t.Fatal(err)
	}
	if v.Receipt.KeyID != s.KeyID() || v.KeyID != s.KeyID() {
		t.Fatal("key id")
	}
	if err := receipt.ValidateV2Schema(v.Payload); err != nil {
		t.Fatal(err)
	}
	// also with other keys in the set; selection is by keyid
	other := testkit.NewSigner()
	if _, err := receipt.VerifyV2(doc, []receipt.VerifyKey{other.VerifyKey(), s.VerifyKey()}); err != nil {
		t.Fatal(err)
	}
	if !receipt.IsEnvelope(doc) || receipt.IsEnvelope(s.SignReceipt(testkit.Receipt())) {
		t.Fatal("IsEnvelope")
	}
}

func TestV2Refusals(t *testing.T) {
	s := testkit.NewSigner()
	other := testkit.NewSigner()
	keys := []receipt.VerifyKey{s.VerifyKey()}
	good := s.SignReceiptV2(s.ReceiptV2())
	var env receipt.Envelope
	_ = json.Unmarshal(good, &env)
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	mutate := func(f func(*receipt.Envelope)) []byte {
		e := env
		e.Signatures = append([]receipt.EnvelopeSig(nil), env.Signatures...)
		f(&e)
		b, _ := json.Marshal(e)
		return b
	}
	repl := func(old, new string) []byte {
		if !strings.Contains(string(payload), old) {
			t.Fatalf("payload has no %q", old)
		}
		return []byte(strings.Replace(string(payload), old, new, 1))
	}
	withV2 := func(f func(*receipt.ReceiptV2)) []byte {
		r := s.ReceiptV2()
		f(&r)
		return s.SignReceiptV2(r)
	}
	cases := map[string][]byte{
		"wrong payloadType":  mutate(func(e *receipt.Envelope) { e.PayloadType = "application/vnd.skrun.receipt.v1+json" }),
		"skgate payloadType": mutate(func(e *receipt.Envelope) { e.PayloadType = "application/vnd.skgate.decision.v1+json" }),
		"no signature":       mutate(func(e *receipt.Envelope) { e.Signatures = nil }),
		"two signatures":     mutate(func(e *receipt.Envelope) { e.Signatures = append(e.Signatures, e.Signatures[0]) }),
		"two signatures, one good": mutate(func(e *receipt.Envelope) {
			e.Signatures = append(e.Signatures, receipt.EnvelopeSig{KeyID: other.KeyID(), Sig: e.Signatures[0].Sig})
		}),
		"unknown keyid":         mutate(func(e *receipt.Envelope) { e.Signatures[0].KeyID = "sha256:" + strings.Repeat("0", 64) }),
		"empty keyid":           mutate(func(e *receipt.Envelope) { e.Signatures[0].KeyID = "" }),
		"garbage signature":     mutate(func(e *receipt.Envelope) { e.Signatures[0].Sig = "zz" }),
		"non-canonical payload": mutate(func(e *receipt.Envelope) { e.Payload = strings.TrimRight(e.Payload, "=") }),
		"tampered payload": mutate(func(e *receipt.Envelope) {
			e.Payload = base64.StdEncoding.EncodeToString(repl(`"run_id":"run-1"`, `"run_id":"run-2"`))
		}),
		"signed by another key (keyid of the trusted key)": other.SignPayloadV2(payload, s.KeyID()),
		"keyid mismatch (key_id != keyid)":                 s.SignPayloadV2(repl(s.KeyID(), other.KeyID()), s.KeyID()),
		"unknown member":                                   s.SignPayloadV2(repl(`{"schema_version"`, `{"stdout":"x","schema_version"`), s.KeyID()),
		"duplicate member":                                 s.SignPayloadV2(repl(`"tenant":"default"`, `"tenant":"default","tenant":"other"`), s.KeyID()),
		"v1 schema_version":                                s.SignPayloadV2(repl(receipt.SchemaVersionV2, "1.0.0"), s.KeyID()),
		"trailing payload data":                            s.SignPayloadV2(append(append([]byte{}, payload...), []byte(` {}`)...), s.KeyID()),
		"envelope unknown member":                          []byte(strings.Replace(string(good), `{"payloadType"`, `{"extra":1,"payloadType"`, 1)),
		"envelope duplicate member":                        []byte(strings.Replace(string(good), `{"payloadType":"`+receipt.PayloadTypeV2+`"`, `{"payloadType":"x","payloadType":"`+receipt.PayloadTypeV2+`"`, 1)),
		"v1 receipt":                                       s.SignReceipt(testkit.Receipt()),
		"schema: tenant missing":                           s.SignPayloadV2(repl(`"tenant":"default",`, ``), s.KeyID()),
		"schema: uppercase environment":                    withV2(func(r *receipt.ReceiptV2) { r.Environment = "Prod" }),
		"schema: SUCCESS with exit 1":                      withV2(func(r *receipt.ReceiptV2) { r.ExitCode = 1 }),
		"schema: ABORTED without aborted_at":               withV2(func(r *receipt.ReceiptV2) { r.Result, r.AbortReason = receipt.ResultAborted, receipt.AbortRevoked }),
		"schema: free-text abort reason": withV2(func(r *receipt.ReceiptV2) {
			r.Result, r.AbortedAt, r.AbortReason = receipt.ResultAborted, r.FinishedAt, "because"
		}),
		"schema: zero trace id":                      withV2(func(r *receipt.ReceiptV2) { r.TraceParent = "00-" + strings.Repeat("0", 32) + "-00f067aa0ba902b7-01" }),
		"schema: no authorization (production)":      withV2(func(r *receipt.ReceiptV2) { r.AuthorizationID = "" }),
		"schema: unknown mode":                       withV2(func(r *receipt.ReceiptV2) { r.Mode = "debug" }),
		"schema: uppercase digest":                   withV2(func(r *receipt.ReceiptV2) { r.TreeDigest = "sha256:" + strings.Repeat("A", 64) }),
		"schema: impossible date (format date-time)": withV2(func(r *receipt.ReceiptV2) { r.StartedAt = "2026-02-30T10:00:00Z" }),
		"schema: local time":                         withV2(func(r *receipt.ReceiptV2) { r.FinishedAt = "2026-12-01T10:01:02+01:00" }),
		"garbage":                                    []byte("nope"),
		"oversized":                                  append([]byte(`{"payloadType":"`), make([]byte, 2<<20)...),
	}
	for name, doc := range cases {
		if _, err := receipt.VerifyV2(doc, keys); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := receipt.VerifyV2(good, keys); err != nil {
		t.Fatal(err)
	}
	if _, err := receipt.VerifyV2(good, nil); err == nil {
		t.Error("no trusted keys accepted")
	}
}

// The impossible date passes the field-by-field checks and is caught only by the vendored schema: the schema validation is real.
func TestV2SchemaCatchesWhatTheFieldChecksMiss(t *testing.T) {
	s := testkit.NewSigner()
	r := s.ReceiptV2()
	r.StartedAt = "2026-02-30T10:00:00Z"
	if err := r.Validate(); err != nil {
		t.Fatalf("field checks refused it already: %v", err)
	}
	p, _ := json.Marshal(r)
	if err := receipt.ValidateV2Schema(p); err == nil {
		t.Fatal("schema accepted an impossible date")
	}
	_, err := receipt.VerifyV2(s.SignReceiptV2(r), []receipt.VerifyKey{s.VerifyKey()})
	if err == nil || !strings.Contains(err.Error(), "schema") {
		t.Fatalf("want a schema refusal, got %v", err)
	}
}

func TestV2KeyWindow(t *testing.T) {
	s := testkit.NewSigner()
	doc := s.SignReceiptV2(s.ReceiptV2())
	fin := testkit.T0.Add(time.Minute + 2500*time.Millisecond)
	for name, k := range map[string]receipt.VerifyKey{
		"revoked":            {KeyID: s.KeyID(), Public: s.Pub, Revoked: true},
		"not yet valid":      {KeyID: s.KeyID(), Public: s.Pub, NotBefore: fin.Add(time.Second)},
		"expired before end": {KeyID: s.KeyID(), Public: s.Pub, NotAfter: fin.Add(-time.Second)},
		"malformed key":      {KeyID: s.KeyID(), Public: s.Pub[:16]},
	} {
		if _, err := receipt.VerifyV2(doc, []receipt.VerifyKey{k}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, k := range map[string]receipt.VerifyKey{
		"inside window":   {KeyID: s.KeyID(), Public: s.Pub, NotBefore: fin.Add(-time.Hour), NotAfter: fin.Add(time.Hour)},
		"window boundary": {KeyID: s.KeyID(), Public: s.Pub, NotBefore: fin, NotAfter: fin},
	} {
		if _, err := receipt.VerifyV2(doc, []receipt.VerifyKey{k}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseKeySet(t *testing.T) {
	s := testkit.NewSigner()
	o := testkit.NewSigner()
	entry := func(kid, pub, extra string) string {
		return `{"key_id":"` + kid + `","public_key_hex":"` + pub + `"` + extra + `}`
	}
	good := `{"keys":[` + entry(s.KeyID(), s.PubHex(), `,"not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"`) + `,` + entry(o.KeyID(), o.PubHex(), `,"revoked":true`) + `]}`
	ks, err := receipt.ParseKeySet([]byte(good))
	if err != nil || len(ks) != 2 || ks[0].NotBefore.IsZero() || !ks[1].Revoked {
		t.Fatalf("%+v %v", ks, err)
	}
	if got := receipt.PublicKeysAt(ks, testkit.T0); len(got) != 1 || !got[0].Equal(s.Pub) {
		t.Fatal("PublicKeysAt must leave out revoked keys")
	}
	if len(receipt.PublicKeysAt(ks, time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC))) != 0 {
		t.Fatal("PublicKeysAt must leave out keys outside their window")
	}
	hexForm, err := receipt.ParseKeySet([]byte("# c\n" + s.PubHex() + "\n"))
	if err != nil || len(hexForm) != 1 || hexForm[0].KeyID != s.KeyID() {
		t.Fatalf("%+v %v", hexForm, err)
	}
	for name, bad := range map[string]string{
		"key_id of another key": `{"keys":[` + entry(o.KeyID(), s.PubHex(), "") + `]}`,
		"duplicate key":         `{"keys":[` + entry(s.KeyID(), s.PubHex(), "") + `,` + entry(s.KeyID(), s.PubHex(), "") + `]}`,
		"empty":                 `{"keys":[]}`,
		"unknown member":        `{"keys":[` + entry(s.KeyID(), s.PubHex(), `,"purpose":"x"`) + `]}`,
		"duplicate member":      `{"keys":[` + entry(s.KeyID(), s.PubHex(), `,"revoked":true,"revoked":false`) + `]}`,
		"bad time":              `{"keys":[` + entry(s.KeyID(), s.PubHex(), `,"not_before":"yesterday"`) + `]}`,
		"inverted window":       `{"keys":[` + entry(s.KeyID(), s.PubHex(), `,"not_before":"2027-01-01T00:00:00Z","not_after":"2026-01-01T00:00:00Z"`) + `]}`,
		"short key":             `{"keys":[` + entry(s.KeyID(), "abcd", "") + `]}`,
		"hex garbage":           "zz",
	} {
		if _, err := receipt.ParseKeySet([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
