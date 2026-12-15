package redact_test

import (
	"strings"
	"testing"

	"github.com/domehahn/sktrace/pkg/redact"
)

func TestAllowsIdentifiersAndDigests(t *testing.T) {
	ok := map[string]string{"decision_id": "dec-1", "skill.digest": "sha256:" + strings.Repeat("a", 64), "exit_code": "0", "isolation_backend": "bubblewrap", "team": "platform"}
	if err := redact.Check(ok); err != nil {
		t.Fatal(err)
	}
}

func TestRefusesContentAndCredentialKeys(t *testing.T) {
	for _, k := range []string{"prompt", "llm.prompt_text", "completion", "response_body", "message", "file_content", "source_code", "api_key", "apikey", "password", "auth_token", "client_secret", "stdout", "stderr", "input", "output", "cookie", "bearer", "credentials"} {
		if err := redact.Check(map[string]string{k: "x"}); err == nil {
			t.Errorf("key %q accepted", k)
		}
	}
}

func TestRefusesCredentialLookingValues(t *testing.T) {
	for _, v := range []string{"skv_" + strings.Repeat("a", 64), "skvp_" + strings.Repeat("0", 64), "ghp_" + strings.Repeat("A", 36), "sk-" + strings.Repeat("a", 30),
		"AKIAABCDEFGHIJKLMNOP", "Bearer abcdefghijklmnopqrstuvwxyz", "-----BEGIN PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghij", "xoxb-1234567890-abcdef"} {
		if err := redact.Check(map[string]string{"note": v}); err == nil {
			t.Errorf("value %q accepted", v)
		}
		if err := redact.CheckText("name", v); err == nil {
			t.Errorf("text %q accepted", v)
		}
	}
}

func TestLimitsAndShape(t *testing.T) {
	if err := redact.Check(map[string]string{"k": strings.Repeat("x", redact.MaxValueLen+1)}); err == nil {
		t.Error("long value")
	}
	if err := redact.Check(map[string]string{"k": "a\nb"}); err == nil {
		t.Error("newline")
	}
	if err := redact.Check(map[string]string{"Bad Key": "x"}); err == nil {
		t.Error("key shape")
	}
	many := map[string]string{}
	for i := 0; i <= redact.MaxAttrs; i++ {
		many["k"+strings.Repeat("a", i%5)+string(rune('a'+i%26))+string(rune('a'+i/26))] = "v"
	}
	if len(many) > redact.MaxAttrs {
		if err := redact.Check(many); err == nil {
			t.Error("too many attributes")
		}
	}
	if err := redact.CheckText("n", strings.Repeat("x", redact.MaxValueLen+1)); err == nil {
		t.Error("long text")
	}
}
