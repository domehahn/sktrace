package otlp_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/sktrace/internal/testkit"
	"github.com/domehahn/sktrace/pkg/ingest"
	"github.com/domehahn/sktrace/pkg/otlp"
	"github.com/domehahn/sktrace/pkg/trace"
)

func receiptSpan(t *testing.T) *trace.Span {
	s := testkit.NewSigner()
	sp, err := ingest.Receipt(s.SignReceipt(testkit.Receipt()), []ed25519.PublicKey{s.Pub}, ingest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func decode(t *testing.T, body []byte) map[string]any {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func first(m map[string]any) map[string]any {
	rs := m["resourceSpans"].([]any)[0].(map[string]any)
	return rs["scopeSpans"].([]any)[0].(map[string]any)["spans"].([]any)[0].(map[string]any)
}

func attrs(sp map[string]any) map[string]any {
	out := map[string]any{}
	for _, a := range sp["attributes"].([]any) {
		kv := a.(map[string]any)
		v := kv["value"].(map[string]any)
		for _, x := range v {
			out[kv["key"].(string)] = x
		}
	}
	return out
}

func TestOTLPJSONShape(t *testing.T) {
	sp := receiptSpan(t)
	body, err := otlp.Marshal([]*trace.Span{sp}, "0.2.0")
	if err != nil {
		t.Fatal(err)
	}
	m := decode(t, body)
	rs := m["resourceSpans"].([]any)[0].(map[string]any)
	res := rs["resource"].(map[string]any)["attributes"].([]any)
	if len(res) != 2 || res[0].(map[string]any)["key"] != "service.name" {
		t.Fatalf("resource: %v", res)
	}
	o := first(m)
	// lowerCamelCase, hex ids, nanosecond decimal strings, integer enums
	if o["traceId"] != sp.TraceID || o["spanId"] != sp.SpanID || len(o["traceId"].(string)) != 32 || len(o["spanId"].(string)) != 16 {
		t.Fatalf("ids: %v", o)
	}
	if o["startTimeUnixNano"] != "1796119260000000000" && o["startTimeUnixNano"] == nil {
		t.Fatal("start")
	}
	st, en := o["startTimeUnixNano"].(string), o["endTimeUnixNano"].(string)
	if len(st) != 19 || len(en) != 19 || st >= en {
		t.Fatalf("times %s %s", st, en)
	}
	if o["kind"].(float64) != 1 || o["status"].(map[string]any)["code"].(float64) != 1 {
		t.Fatalf("kind/status %v", o)
	}
	a := attrs(o)
	for k, want := range map[string]any{"skgate.decision_id": "dec-1", "skgate.authorization_id": "auth-1", "skrun.run_id": "run-1", "skrun.attempt_id": "att-1",
		"skill.artifact_digest": testkit.Digest("a"), "sktrace.source": "skrun-receipt", "sktrace.unverified": false} {
		if a[k] != want {
			t.Errorf("attr %s = %v, want %v", k, a[k], want)
		}
	}
	if _, ok := o["parentSpanId"]; ok {
		t.Error("empty parent must be omitted")
	}
}

func TestErrorStatusAndUnverifiedMarkerAndEvents(t *testing.T) {
	s := testkit.NewSigner()
	r := testkit.Receipt()
	r.Aborted = "revoked"
	r.ExitCode = 1
	sp, _ := ingest.Receipt(s.SignReceipt(r), []ed25519.PublicKey{s.Pub}, ingest.Options{})
	o := first(decode(t, mustMarshal(t, sp)))
	if o["status"].(map[string]any)["code"].(float64) != 2 || len(o["events"].([]any)) != 1 {
		t.Fatalf("%v", o)
	}
	tr := trace.NewTracer()
	m := tr.StartSpan("", "", "", "manual", trace.SpanKindTool)
	e, _ := tr.EndSpan(m.SpanID, "OK", "")
	if attrs(first(decode(t, mustMarshal(t, e))))["sktrace.unverified"] != true {
		t.Fatal("manual spans must be flagged unverified in the export")
	}
}

func mustMarshal(t *testing.T, sp *trace.Span) []byte {
	b, err := otlp.Marshal([]*trace.Span{sp}, "x")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestInvalidSpansAreNotExported(t *testing.T) {
	sp := receiptSpan(t)
	sp.DurationMs += 1000
	if _, err := otlp.Marshal([]*trace.Span{sp}, "x"); err == nil {
		t.Fatal("a span with a supplied duration was exported")
	}
}

func TestDeterministic(t *testing.T) {
	sp := receiptSpan(t)
	a, _ := otlp.Marshal([]*trace.Span{sp}, "x")
	b, _ := otlp.Marshal([]*trace.Span{sp}, "x")
	if string(a) != string(b) {
		t.Fatal("output must be deterministic")
	}
}

func TestPost(t *testing.T) {
	var gotAuth, gotCT, gotBody, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotAuth, gotCT, gotBody, gotPath = r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(b), r.URL.Path
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	if err := otlp.Post(context.Background(), srv.URL+"/v1/traces", "tok", []byte(`{"x":1}`), nil); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer tok" || gotCT != "application/json" || gotBody != `{"x":1}` || gotPath != "/v1/traces" {
		t.Fatalf("%q %q %q %q", gotAuth, gotCT, gotBody, gotPath)
	}
}

func TestPostRefusals(t *testing.T) {
	for name, ep := range map[string]string{"scheme": "ftp://x/y", "no host": "https:///x", "userinfo": "https://u:p@example.com/v1/traces", "garbage": "::"} {
		if err := otlp.Post(context.Background(), ep, "", nil, nil); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := otlp.Post(context.Background(), "http://collector.example.com/v1/traces", "tok", nil, nil); err == nil || !strings.Contains(err.Error(), "plain http") {
		t.Errorf("token over plain http to a remote host: %v", err)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer bad.Close()
	if err := otlp.Post(context.Background(), bad.URL, "", []byte("{}"), nil); err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("%v", err)
	}
}

func TestPostDoesNotFollowRedirects(t *testing.T) {
	leaked := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked = true
		}
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 307) }))
	defer redir.Close()
	if err := otlp.Post(context.Background(), redir.URL, "secret", []byte("{}"), &http.Client{Timeout: 5 * time.Second}); err == nil {
		t.Fatal("a redirect must be a failed export")
	}
	if leaked {
		t.Fatal("bearer followed a redirect")
	}
}
