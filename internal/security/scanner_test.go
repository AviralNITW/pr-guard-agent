package security

import (
	"strings"
	"testing"
)

func TestScanAndRedactSecrets(t *testing.T) {
	diff := strings.Join([]string{
		"+++ b/config.py",
		"+AWS_KEY = \"AKIAIOSFODNN7EXAMPLE\"",
		"+OPENAI_KEY = \"sk-proj-1234567890abcdefghij\"",
		"+normal_line = 42",
	}, "\n")

	findings, sanitized := ScanAndRedact(diff)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	if strings.Contains(sanitized, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("expected AWS key to be redacted")
	}
	if strings.Contains(sanitized, "sk-proj-1234567890abcdefghij") {
		t.Fatalf("expected OpenAI key to be redacted")
	}
}

func TestScanDetectsUnsafeTLSAndSQL(t *testing.T) {
	diff := strings.Join([]string{
		"+++ b/db.go",
		"+tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}",
		"+query := fmt.Sprintf(\"SELECT * FROM users WHERE id = %s\", userID)",
	}, "\n")

	findings, _ := ScanAndRedact(diff)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
}

func TestFormatMarkdownClean(t *testing.T) {
	out := FormatMarkdown(nil)
	if !strings.Contains(out, "No hardcoded secrets") {
		t.Fatalf("unexpected clean markdown output: %s", out)
	}
}
