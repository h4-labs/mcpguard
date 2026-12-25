package mcpguard

import (
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"time"
)

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)://([^/@\s]+:[^/@\s]+)@`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9])((?i:Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*)`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9])(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9])((?:sk-[A-Za-z0-9_-]{12,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|gh[oprsu]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|(?:AK|AS)IA[0-9A-Z]{16}|xox[abeprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|(?:gsk_|hf_|npm_)[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{16,}))`),
}

var sensitiveKeyHints = []string{"token", "secret", "password", "passwd", "api_key", "api-key", "apikey", "x-api-key", "authorization", "cookie", "private_key", "private-key"}

// AuditEvent follows OCSF 1.3 API Activity / Detection layout (class_uid 6003).
type AuditEvent struct {
	Time         string         `json:"time"`
	ClassUID     int            `json:"class_uid"`
	CategoryUID  int            `json:"category_uid"`
	ActivityName string         `json:"activity_name"`
	SeverityID   int            `json:"severity_id"`
	Status       string         `json:"status"`
	Subject      string         `json:"actor_subject,omitempty"`
	ToolName     string         `json:"tool_name,omitempty"`
	Violation    string         `json:"violation_code,omitempty"`
	Detail       string         `json:"message,omitempty"`
	Args         map[string]any `json:"args_redacted,omitempty"`
}

// RedactString masks known credential patterns inside strings while preserving surrounding delimiters.
func RedactString(s string) string {
	out := s
	for _, re := range secretPatterns {
		out = replaceSecretGroup1(out, re, "[REDACTED]")
	}
	return out
}

func replaceSecretGroup1(s string, re *regexp.Regexp, tag string) string {
	var b strings.Builder
	pos := 0
	changed := false
	for pos < len(s) {
		idx := re.FindStringSubmatchIndex(s[pos:])
		if idx == nil || len(idx) < 4 || idx[2] < 0 || idx[3] <= idx[2] {
			break
		}
		changed = true
		b.WriteString(s[pos : pos+idx[2]])
		b.WriteString(tag)
		pos += idx[3]
	}
	if !changed {
		return s
	}
	b.WriteString(s[pos:])
	return b.String()
}

// RedactMap deep-clones args while redacting secret-bearing keys and values.
func RedactMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if isSensitiveKey(k) {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = redactAny(v)
	}
	return out
}

func redactAny(v any) any {
	switch val := v.(type) {
	case string:
		return RedactString(val)
	case map[string]any:
		return RedactMap(val)
	case []any:
		res := make([]any, len(val))
		for i, item := range val {
			res[i] = redactAny(item)
		}
		return res
	default:
		return val
	}
}

func isSensitiveKey(k string) bool {
	low := strings.ToLower(k)
	for _, hint := range sensitiveKeyHints {
		if strings.Contains(low, hint) {
			return true
		}
	}
	return false
}

// EmitAuditEvent writes a single redacted OCSF JSON line to w if w != nil.
func EmitAuditEvent(w io.Writer, ev AuditEvent) error {
	if w == nil {
		return nil
	}
	if ev.Time == "" {
		ev.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if ev.ClassUID == 0 {
		ev.ClassUID = 6003
		ev.CategoryUID = 6
	}
	ev.Subject = RedactString(ev.Subject)
	ev.ToolName = RedactString(ev.ToolName)
	ev.Detail = RedactString(ev.Detail)
	ev.Args = RedactMap(ev.Args)
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}
