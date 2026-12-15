package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/sktrace/internal/testkit"
	"github.com/domehahn/sktrace/pkg/gateenv"
)

func do(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	rc := run(args, &o, &e)
	return rc, o.String(), e.String()
}

type env struct {
	t                             *testing.T
	dir, db                       string
	gate, rt                      *testkit.Signer
	gateKeys, rtKeys              string
	decision, authorization, rcpt string
}

func write(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newEnv(t *testing.T) *env {
	t.Helper()
	d := t.TempDir()
	e := &env{t: t, dir: d, db: filepath.Join(d, "t.jsonl"), gate: testkit.NewSigner(), rt: testkit.NewSigner()}
	e.gateKeys = write(t, filepath.Join(d, "gate.keys"), []byte(e.gate.PubHex()+"\n"))
	e.rtKeys = write(t, filepath.Join(d, "rt.keys"), []byte(e.rt.PubHex()+"\n"))
	e.decision = write(t, filepath.Join(d, "dec.json"), e.gate.Envelope(gateenv.DecisionPayloadType, testkit.J(e.gate.DecisionPayload())))
	e.authorization = write(t, filepath.Join(d, "auth.json"), e.gate.Envelope(gateenv.AuthorizationPayloadType, testkit.J(e.gate.AuthorizationPayload())))
	e.rcpt = write(t, filepath.Join(d, "receipt.json"), e.rt.SignReceipt(testkit.Receipt()))
	return e
}

func (e *env) ingestAll() {
	e.t.Helper()
	for _, a := range [][]string{
		{"ingest", "decision", "--file", e.decision, "--keys", e.gateKeys, "--db", e.db},
		{"ingest", "authorization", "--file", e.authorization, "--keys", e.gateKeys, "--db", e.db},
		{"ingest", "receipt", "--file", e.rcpt, "--keys", e.rtKeys, "--db", e.db},
	} {
		if rc, _, er := do(a...); rc != 0 {
			e.t.Fatalf("%v: %d %s", a, rc, er)
		}
	}
}

func TestFullLifecycleThroughTheCLI(t *testing.T) {
	e := newEnv(t)
	e.ingestAll()
	rc, out, er := do("chain", "--authorization-id", "auth-1", "--db", e.db)
	if rc != 0 {
		t.Fatalf("%d %s %s", rc, out, er)
	}
	var res []struct {
		Complete bool
		Chain    []struct{ Kind string }
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || len(res) != 1 || !res[0].Complete || len(res[0].Chain) != 4 {
		t.Fatalf("%v %s", err, out)
	}
	if rc, _, _ := do("verify", "--db", e.db); rc != 0 {
		t.Fatal("verify")
	}
	rc, out, _ = do("query", "--run-id", "run-1", "--verified-only", "--db", e.db)
	var spans []map[string]any
	_ = json.Unmarshal([]byte(out), &spans)
	if rc != 0 || len(spans) != 1 || spans[0]["unverified"] != false || spans[0]["attempt_id"] != "att-1" {
		t.Fatalf("%d %s", rc, out)
	}
	if rc, out, _ := do("query", "--package-digest", testkit.Digest("d"), "--db", e.db); rc != 0 || !strings.Contains(out, "run-1") {
		t.Fatalf("package digest query: %s", out)
	}
	if rc, out, _ := do("query", "--run-id", "nope", "--db", e.db); rc != 0 || strings.TrimSpace(out) != "[]" {
		t.Fatalf("%q", out)
	}
}

func TestIncompleteChainExitsTwo(t *testing.T) {
	e := newEnv(t)
	if rc, _, er := do("ingest", "receipt", "--file", e.rcpt, "--keys", e.rtKeys, "--db", e.db); rc != 0 {
		t.Fatal(er)
	}
	rc, out, er := do("chain", "--authorization-id", "auth-1", "--db", e.db)
	if rc != exitNo || !strings.Contains(er, "not complete") || !strings.Contains(out, `"decision"`) {
		t.Fatalf("%d %s %s", rc, out, er)
	}
	if rc, _, _ := do("chain", "--authorization-id", "unknown", "--db", e.db); rc != exitNo {
		t.Fatal("unknown authorization must not succeed")
	}
	if rc, _, _ := do("chain", "--db", e.db); rc != exitNo && rc != exitErr {
		t.Fatal("no selector")
	}
}

func TestIngestRefusals(t *testing.T) {
	e := newEnv(t)
	other := testkit.NewSigner()
	otherKeys := write(t, filepath.Join(e.dir, "other.keys"), []byte(other.PubHex()))
	unsigned, _ := json.Marshal(testkit.Receipt())
	un := write(t, filepath.Join(e.dir, "unsigned.json"), unsigned)
	for name, a := range map[string][]string{
		"unsigned receipt":          {"ingest", "receipt", "--file", un, "--keys", e.rtKeys, "--db", e.db},
		"receipt, untrusted key":    {"ingest", "receipt", "--file", e.rcpt, "--keys", otherKeys, "--db", e.db},
		"decision, untrusted key":   {"ingest", "decision", "--file", e.decision, "--keys", otherKeys, "--db", e.db},
		"authorization as decision": {"ingest", "decision", "--file", e.authorization, "--keys", e.gateKeys, "--db", e.db},
		"no keys flag":              {"ingest", "receipt", "--file", e.rcpt, "--db", e.db},
		"no file flag":              {"ingest", "receipt", "--keys", e.rtKeys, "--db", e.db},
		"unknown kind":              {"ingest", "span", "--file", e.rcpt, "--keys", e.rtKeys, "--db", e.db},
	} {
		if rc, _, _ := do(a...); rc == 0 {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := os.Stat(e.db); err == nil {
		if rc, out, _ := do("query", "--db", e.db); rc != 0 || strings.TrimSpace(out) != "[]" {
			t.Fatalf("refused evidence leaked into the store: %s", out)
		}
	}
	// the same receipt twice
	if rc, _, _ := do("ingest", "receipt", "--file", e.rcpt, "--keys", e.rtKeys, "--db", e.db); rc != 0 {
		t.Fatal("first ingest")
	}
	if rc, _, er := do("ingest", "receipt", "--file", e.rcpt, "--keys", e.rtKeys, "--db", e.db); rc == 0 || !strings.Contains(er, "already recorded") {
		t.Fatalf("duplicate receipt: %d %s", rc, er)
	}
}

func TestRecordMeasuresAndCannotBeGivenADuration(t *testing.T) {
	db := filepath.Join(t.TempDir(), "t.jsonl")
	skill := testkit.Digest("a")
	rc, _, er := do("record", "--name", "slow", "--skill", skill, "--db", db, "--", "sh", "-c", "sleep 0.3")
	if rc != 0 {
		t.Fatalf("%d %s", rc, er)
	}
	_, out, _ := do("query", "--db", db)
	var spans []struct {
		DurationMs int64  `json:"duration_ms"`
		Unverified bool   `json:"unverified"`
		Source     string `json:"source"`
		Attributes map[string]string
	}
	_ = json.Unmarshal([]byte(out), &spans)
	if len(spans) != 1 || spans[0].DurationMs < 250 || spans[0].DurationMs > 3000 || !spans[0].Unverified || spans[0].Source != "record" || spans[0].Attributes["exit_code"] != "0" {
		t.Fatalf("%s", out)
	}
	if rc, _, er := do("record", "--name", "x", "--duration", "5", "--db", db, "--", "true"); rc == 0 || !strings.Contains(er, "removed") {
		t.Fatalf("--duration must not exist: %d %s", rc, er)
	}
	if rc, _, _ := do("record", "--name", "x", "--db", db); rc == 0 {
		t.Fatal("record without a command")
	}
	if rc, _, _ := do("record", "--name", "x", "--skill", "sha256:zz", "--db", db, "--", "true"); rc == 0 {
		t.Fatal("bad skill digest")
	}
	if rc, _, _ := do("record", "--name", "x", "--kind", "WEIRD", "--db", db, "--", "true"); rc == 0 {
		t.Fatal("bad kind")
	}
	// the command's exit status is propagated and recorded as ERROR
	rc, _, _ = do("record", "--name", "fails", "--db", db, "--", "sh", "-c", "exit 7")
	if rc != 7 {
		t.Fatalf("exit status not propagated: %d", rc)
	}
	if _, out, _ := do("query", "--db", db); !strings.Contains(out, `"ERROR"`) {
		t.Fatal("failed command not recorded as ERROR")
	}
	// content and credentials are refused as attributes
	if rc, _, _ := do("record", "--name", "x", "--attr", "prompt=hello", "--db", db, "--", "true"); rc == 0 {
		t.Fatal("prompt attribute stored")
	}
	if rc, _, _ := do("record", "--name", "x", "--attr", "note=ghp_"+strings.Repeat("A", 36), "--db", db, "--", "true"); rc == 0 {
		t.Fatal("credential-looking value stored")
	}
	// recorded spans never count as verified
	if _, out, _ := do("query", "--verified-only", "--db", db); strings.TrimSpace(out) != "[]" {
		t.Fatalf("unverified spans listed as verified: %s", out)
	}
}

func TestVerifyDetectsTamperingAndPinnedHead(t *testing.T) {
	e := newEnv(t)
	e.ingestAll()
	_, out, _ := do("verify", "--db", e.db)
	f := strings.Fields(out)
	head := f[len(f)-1]
	if rc, _, _ := do("verify", "--db", e.db, "--head-seq", "3", "--head-hash", head); rc != 0 {
		t.Fatal("pinned head")
	}
	if rc, _, _ := do("verify", "--db", e.db, "--head-seq", "2", "--head-hash", head); rc != exitNo {
		t.Fatal("wrong pin accepted")
	}
	if rc, _, _ := do("verify", "--db", e.db, "--head-seq", "3"); rc != exitErr {
		t.Fatal("half a pin accepted")
	}
	b, _ := os.ReadFile(e.db)
	_ = os.WriteFile(e.db, []byte(strings.Replace(string(b), `"status":"OK"`, `"status":"ERROR"`, 1)), 0o600)
	if rc, _, _ := do("verify", "--db", e.db); rc != exitNo {
		t.Fatal("tampered store verified")
	}
	if rc, _, _ := do("query", "--db", e.db); rc == 0 {
		t.Fatal("query on a tampered store succeeded")
	}
	if rc, _, _ := do("chain", "--authorization-id", "auth-1", "--db", e.db); rc == 0 {
		t.Fatal("chain on a tampered store succeeded")
	}
}

func TestExportToFileAndToACollector(t *testing.T) {
	e := newEnv(t)
	e.ingestAll()
	of := filepath.Join(e.dir, "otlp.json")
	if rc, _, er := do("export", "--out", of, "--verified-only", "--db", e.db); rc != 0 {
		t.Fatal(er)
	}
	b, _ := os.ReadFile(of)
	if !strings.Contains(string(b), "resourceSpans") || !strings.Contains(string(b), "skgate.authorization_id") {
		t.Fatalf("%s", b)
	}
	if fi, _ := os.Stat(of); fi.Mode().Perm() != 0o600 {
		t.Fatal("export file mode")
	}
	var got, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bb, _ := io.ReadAll(r.Body)
		got, auth = string(bb), r.Header.Get("Authorization")
	}))
	defer srv.Close()
	t.Setenv("SKT_TOKEN", "tok")
	if rc, _, er := do("export", "--otlp-endpoint", srv.URL+"/v1/traces", "--token-env", "SKT_TOKEN", "--db", e.db); rc != 0 {
		t.Fatal(er)
	}
	if got != string(b) || auth != "Bearer tok" {
		t.Fatal("collector did not receive the exported spans")
	}
	if rc, _, _ := do("export", "--db", e.db); rc == 0 {
		t.Fatal("no destination")
	}
	if rc, _, _ := do("export", "--out", of, "--otlp-endpoint", srv.URL, "--db", e.db); rc == 0 {
		t.Fatal("two destinations")
	}
	if rc, _, _ := do("export", "--out", of, "--run-id", "none", "--db", e.db); rc == 0 {
		t.Fatal("empty export reported success")
	}
	if rc, _, _ := do("export", "--otlp-endpoint", srv.URL, "--token-env", "SKT_UNSET_X", "--db", e.db); rc == 0 {
		t.Fatal("empty token env accepted")
	}
}

func TestCostUsageAndVersion(t *testing.T) {
	if rc, out, _ := do("cost", "--model", "gpt-4o", "--prompt-tokens", "1000", "--completion-tokens", "1000"); rc != 0 || !strings.Contains(out, "{") {
		t.Fatal("cost")
	}
	if rc, _, _ := do(); rc != exitErr {
		t.Fatal("no args")
	}
	if rc, _, _ := do("bogus"); rc != exitErr {
		t.Fatal("bogus")
	}
	if rc, out, _ := do("version"); rc != 0 || !strings.Contains(out, version) {
		t.Fatal("version")
	}
}
