package security

import (
	"fmt"
	"regexp"
	"strings"
)

// Finding represents a deterministic security or policy issue found in a PR diff.
type Finding struct {
	RuleID   string
	Severity string // "CRITICAL" | "HIGH" | "MEDIUM"
	Message  string
	Line     string
}

type rule struct {
	id       string
	severity string
	message  string
	pattern  *regexp.Regexp
	redact   bool
}

var rules = []rule{
	{
		id:       "SEC-001",
		severity: "CRITICAL",
		message:  "Possible hardcoded AWS access key detected in added code.",
		pattern:  regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		redact:   true,
	},
	{
		id:       "SEC-002",
		severity: "CRITICAL",
		message:  "Possible hardcoded OpenAI/API secret key detected in added code.",
		pattern:  regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b`),
		redact:   true,
	},
	{
		id:       "SEC-003",
		severity: "CRITICAL",
		message:  "Possible hardcoded GitHub personal access token detected in added code.",
		pattern:  regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`),
		redact:   true,
	},
	{
		id:       "SEC-004",
		severity: "CRITICAL",
		message:  "Private key material detected in PR diff.",
		pattern:  regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`),
		redact:   true,
	},
	{
		id:       "SEC-005",
		severity: "HIGH",
		message:  "TLS certificate verification appears disabled.",
		pattern:  regexp.MustCompile(`(?i)(?:InsecureSkipVerify\s*:\s*true|verify\s*=\s*False)`),
	},
	{
		id:       "SEC-006",
		severity: "HIGH",
		message:  "Dynamic code execution (eval/exec) detected; verify input sanitization.",
		pattern:  regexp.MustCompile(`\b(?:eval|exec)\s*\(`),
	},
	{
		id:       "SEC-007",
		severity: "HIGH",
		message:  "Possible SQL string interpolation detected; use parameterized queries.",
		pattern:  regexp.MustCompile(`(?i)(?:SELECT|INSERT|UPDATE|DELETE)\b.*(?:\+|%s|fmt\.Sprintf)`),
	},
}

// ScanAndRedact scans only added diff lines ("+") for secrets and high-risk patterns.
// It returns deterministic findings along with a diff copy where secret values are redacted
// before sending the diff to any external LLM provider.
func ScanAndRedact(diff string) ([]Finding, string) {
	lines := strings.Split(diff, "\n")
	var findings []Finding
	sanitized := make([]string, len(lines))

	for i, line := range lines {
		out := line
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			for _, r := range rules {
				if r.pattern.MatchString(out) {
					preview := strings.TrimSpace(line)
					if r.redact {
						out = r.pattern.ReplaceAllString(out, "[REDACTED_SECRET]")
						preview = r.pattern.ReplaceAllString(preview, "[REDACTED_SECRET]")
					}
					if len(preview) > 100 {
						preview = preview[:100] + "..."
					}
					findings = append(findings, Finding{
						RuleID:   r.id,
						Severity: r.severity,
						Message:  r.message,
						Line:     preview,
					})
				}
			}
		}
		sanitized[i] = out
	}

	return findings, strings.Join(sanitized, "\n")
}

// FormatMarkdown renders deterministic findings as a markdown section prepended to the PR review.
func FormatMarkdown(findings []Finding) string {
	if len(findings) == 0 {
		return "## Deterministic Pre-LLM Security Scan\n\nNo hardcoded secrets or high-risk patterns detected on added lines.\n\n---\n\n"
	}

	var b strings.Builder
	b.WriteString("## Deterministic Pre-LLM Security Scan\n\n")
	b.WriteString(fmt.Sprintf("Detected **%d** deterministic finding(s) before invoking the LLM. Any secret values were redacted prior to external review.\n\n", len(findings)))
	b.WriteString("| Rule | Severity | Finding | Snippet |\n")
	b.WriteString("|------|----------|---------|---------|\n")
	for _, f := range findings {
		snippet := strings.ReplaceAll(f.Line, "|", "\\|")
		b.WriteString(fmt.Sprintf("| `%s` | **%s** | %s | `%s` |\n", f.RuleID, f.Severity, f.Message, snippet))
	}
	b.WriteString("\n---\n\n")
	return b.String()
}
