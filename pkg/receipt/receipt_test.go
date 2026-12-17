package receipt_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/domehahn/sktrace/internal/testkit"
	"github.com/domehahn/sktrace/pkg/receipt"
)

// The golden receipt was produced by skrun's own internal/receipt code (origin/main 1bf5ced4) with a fixed seed key. If skrun
// changes the signed bytes, or this copy of the struct drifts, this test fails.
const goldenPub = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"

func goldenKeys(t *testing.T) []ed25519.PublicKey {
	b, _ := hex.DecodeString(goldenPub)
	return []ed25519.PublicKey{b}
}

func TestSkrunGoldenReceiptVerifies(t *testing.T) {
	raw, err := os.ReadFile("testdata/skrun-receipt.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := receipt.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Verify(goldenKeys(t)); err != nil {
		t.Fatalf("a receipt produced by skrun does not verify: %v", err)
	}
	// any change to the signed content breaks it
	r.RunID = "run-other"
	if err := r.Verify(goldenKeys(t)); err == nil {
		t.Fatal("modified receipt verified")
	}
}

func TestVerifyFailures(t *testing.T) {
	s := testkit.NewSigner()
	other := testkit.NewSigner()
	raw := s.SignReceipt(testkit.Receipt())
	r, _ := receipt.Parse(raw)
	if err := r.Verify([]ed25519.PublicKey{s.Pub}); err != nil {
		t.Fatal(err)
	}
	if err := r.Verify([]ed25519.PublicKey{other.Pub}); err == nil {
		t.Error("untrusted key accepted")
	}
	if err := r.Verify([]ed25519.PublicKey{other.Pub, s.Pub}); err != nil {
		t.Errorf("key list with the right key refused: %v", err)
	}
	if err := r.Verify(nil); err == nil {
		t.Error("no keys configured accepted")
	}
	un := testkit.Receipt()
	if err := un.Verify([]ed25519.PublicKey{s.Pub}); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Errorf("unsigned: %v", err)
	}
	alg := *r
	alg.SignatureAlgorithm = "rsa"
	if err := alg.Verify([]ed25519.PublicKey{s.Pub}); err == nil {
		t.Error("other algorithm accepted")
	}
	bad := *r
	bad.Signature = "zz"
	if err := bad.Verify([]ed25519.PublicKey{s.Pub}); err == nil {
		t.Error("garbage signature accepted")
	}
	bad.Signature = strings.Repeat("00", 64)
	if err := bad.Verify([]ed25519.PublicKey{s.Pub}); err == nil {
		t.Error("zero signature accepted")
	}
}

func TestParseIsStrict(t *testing.T) {
	s := testkit.NewSigner()
	raw := string(s.SignReceipt(testkit.Receipt()))
	if _, err := receipt.Parse([]byte(strings.Replace(raw, "{", `{"extra":1,`, 1))); err == nil {
		t.Error("unknown member accepted")
	}
	if _, err := receipt.Parse([]byte(raw + " {}")); err == nil {
		t.Error("trailing data accepted")
	}
	if _, err := receipt.Parse([]byte("nope")); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := receipt.Parse(make([]byte, 5<<20)); err == nil {
		t.Error("oversized receipt accepted")
	}
}

func TestDigestExcludesSignatureAndCoversContent(t *testing.T) {
	s := testkit.NewSigner()
	a, _ := receipt.Parse(s.SignReceipt(testkit.Receipt()))
	b, _ := receipt.Parse(s.SignReceipt(testkit.Receipt()))
	da, _ := a.Digest()
	db, _ := b.Digest()
	if da != db {
		t.Fatal("digest depends on the signature")
	}
	b.RunID = "x"
	dc, _ := b.Digest()
	if dc == da {
		t.Fatal("digest does not cover content")
	}
}

func TestKeyParsing(t *testing.T) {
	good := strings.Repeat("ab", 32)
	if ks, err := receipt.ParseKeys("# comment\n\n" + good + "\n" + good + "\n"); err != nil || len(ks) != 2 {
		t.Fatalf("%v", err)
	}
	for _, bad := range []string{"", "# only comment", "zz", "abcd", good + "00"} {
		if _, err := receipt.ParseKeys(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
