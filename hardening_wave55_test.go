package mcpguard

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWave55CheckPathLinkDotDotAndDanglingSymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outsideSub := filepath.Join(outside, "sub")
	if err := os.MkdirAll(outsideSub, 0o755); err != nil {
		t.Fatal(err)
	}

	linkDir := filepath.Join(root, "link")
	if err := os.Symlink(outsideSub, linkDir); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	// link/.. must resolve to outside (NOT root).
	err := CheckPath(linkDir+string(filepath.Separator)+".."+string(filepath.Separator)+"secret.txt", []string{root})
	var v *Violation
	if !errors.As(err, &v) || v.Code != CodePathTraversal {
		t.Fatalf("expected MCP_PATH_TRAVERSAL for link/.., got %v", err)
	}

	dangling := filepath.Join(root, "dangling")
	if err := os.Symlink(filepath.Join(outside, "does-not-exist.txt"), dangling); err != nil {
		t.Fatalf("create dangling symlink: %v", err)
	}
	err = CheckPath(dangling, []string{root})
	if !errors.As(err, &v) || v.Code != CodePathTraversal {
		t.Fatalf("expected MCP_PATH_TRAVERSAL for dangling symlink, got %v", err)
	}

	for _, enc := range []string{
		filepath.Join(root, "%00", "a.txt"),
		filepath.Join(root, "%2500", "a.txt"),
		filepath.Join(root, "%2e%2e%ZZ", "secret"),
	} {
		err = CheckPath(enc, []string{root})
		if !errors.As(err, &v) || v.Code != CodePathTraversal {
			t.Fatalf("expected MCP_PATH_TRAVERSAL for %q, got %v", enc, err)
		}
	}
}

func TestWave55SSRFReservedAndRedirectTimeout(t *testing.T) {
	for _, raw := range []string{"192.0.0.1", "240.0.0.1", "2001:db8::1"} {
		err := CheckIP(netip.MustParseAddr(raw), SSRFOptions{})
		var v *Violation
		if !errors.As(err, &v) || v.Code != CodeSSRF {
			t.Fatalf("expected MCP_SSRF_BLOCKED for %s, got %v", raw, err)
		}
	}

	cli := SafeHTTPClient(SSRFOptions{})
	if cli.Timeout != 30*time.Second {
		t.Fatalf("expected 30s timeout, got %v", cli.Timeout)
	}
	u0, _ := url.Parse("https://93.184.216.34/start")
	u1, _ := url.Parse("https://93.184.216.35/mid")
	u2, _ := url.Parse("https://93.184.216.34/back")
	req := &http.Request{URL: u2, Header: http.Header{"Authorization": {"Bearer secret"}}}
	via := []*http.Request{{URL: u0}, {URL: u1}}
	if err := cli.CheckRedirect(req, via); err != nil {
		// CheckURL on literal public IP passes; simulate redirect from u0 -> u1 directly.
		t.Fatalf("unexpected redirect error: %v", err)
	}
	req2 := &http.Request{URL: u1, Header: http.Header{"Authorization": {"Bearer secret"}, "Cookie": {"s=1"}}}
	if err := cli.CheckRedirect(req2, []*http.Request{{URL: u0}}); err != nil {
		t.Fatalf("unexpected cross-origin redirect error: %v", err)
	}
	if req2.Header.Get("Authorization") != "" || req2.Header.Get("Cookie") != "" {
		t.Fatalf("expected sensitive headers stripped on cross-origin redirect, got %v", req2.Header)
	}
}

func TestWave55RedactAndEmitScrubbing(t *testing.T) {
	sk := "sk" + "-1234567890abcdef1234"
	red := RedactString("https://alice:hunter2@example.com/hook Basic dXNlcjpwYXNz " + sk)
	for _, leak := range []string{"hunter2", "dXNlcjpwYXNz", "1234567890abcdef"} {
		if strings.Contains(red, leak) {
			t.Fatalf("leaked %q in %q", leak, red)
		}
	}

	var buf bytes.Buffer
	err := EmitAuditEvent(&buf, AuditEvent{
		ActivityName: "tools/call",
		Subject:      "user_" + sk,
		ToolName:     "tool_" + sk,
		Detail:       "failed with " + sk,
		Args: map[string]any{
			"x-api-key":   "hdr-secret",
			"api-key":     "k-secret",
			"private-key": "pem-secret",
			"nested":      []any{[]any{sk}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, leak := range []string{"1234567890abcdef", "hdr-secret", "k-secret", "pem-secret"} {
		if strings.Contains(out, leak) {
			t.Fatalf("leaked %q in OCSF event %s", leak, out)
		}
	}
	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	args := parsed["args_redacted"].(map[string]any)
	outer := args["nested"].([]any)
	inner := outer[0].([]any)
	if inner[0] != "[REDACTED]" {
		t.Fatalf("expected nested array redaction, got %#v", args["nested"])
	}
}

func TestWave55PinAllAtomicAndHiddenUnicode(t *testing.T) {
	p := NewToolPinner()
	err := p.PinAll([]ToolDef{
		{Name: "tool_ok", Description: "safe"},
		{Name: "tool_vs", Description: "sneaky\uFE0F"},
	})
	var v *Violation
	if !errors.As(err, &v) || v.Code != CodeHiddenUnicode {
		t.Fatalf("expected MCP_HIDDEN_UNICODE, got %v", err)
	}
	// tool_ok must NOT have been committed when tool_vs failed.
	if err := p.PinAll([]ToolDef{{Name: "tool_ok", Description: "updated safe"}}); err != nil {
		t.Fatalf("expected atomic rollback on failed PinAll, got %v", err)
	}

	err = p.PinAll([]ToolDef{
		{Name: "dup", Description: "a"},
		{Name: "dup", Description: "b"},
	})
	if !errors.As(err, &v) || v.Code != CodeSchemaRugPull {
		t.Fatalf("expected MCP_SCHEMA_RUG_PULL on duplicate snapshot mutation, got %v", err)
	}

	for _, r := range []rune{0x00AD, 0x034F, 0x061C, 0x180E, 0xFE00, 0xE0100} {
		if err := ValidateToolText("t", "a"+string(r)+"b", nil); err == nil {
			t.Fatalf("expected hidden Unicode error for U+%04X", r)
		}
	}

	if err := ValidateToolText("t", "ok", map[string]any{"bad": math.NaN()}); err == nil {
		t.Fatalf("expected error on unmarshalable inputSchema")
	}
}
