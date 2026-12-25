package audit

import (
	"bytes"
	"strings"
	"testing"
	"os"
	"path/filepath"
)

func TestWave55AuditPinningAndEnvRefAndRedaction(t *testing.T) {
	dir := t.TempDir()
	fakeTok := "gh" + "p_" + "1234567890abcdefghijklmnop"
	cfg := `{
  "mcpServers": {
    "uvx_range": { "command": "uvx", "args": ["demo-pkg>=1.0.0"] },
    "uvx_exact": { "command": "uvx", "args": ["demo-pkg==1.2.3"] },
    "uvx_secret": { "command": "uvx", "args": ["https://` + fakeTok + `@example.com/pkg.whl"] },
    "npx_caret": { "command": "npx", "args": ["demo-pkg@^1.2.3"] },
    "npx_main": { "command": "npx", "args": ["demo-pkg@main"] },
    "npx_space": { "command": "npx", "args": ["demo-pkg@1.0.0 - 2.0.0"] },
    "npx_git_main": { "command": "npx", "args": ["git+https://github.com/org/repo.git#main"] },
    "npx_exact": { "command": "npx", "args": ["demo-pkg@1.2.3"] },
    "env_clean": { "command": "node", "args": ["srv.js"], "env": { "API_TOKEN": "$MY_SECRET_VAR", "OTHER": "${OTHER_VAR}" } },
    "env_dirty": { "command": "node", "args": ["srv.js"], "env": { "API_TOKEN": "` + fakeTok + `$suffix" } }
  }
}`
	path := filepath.Join(dir, "mcp.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanPaths([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		if strings.Contains(f.Message, "1234567890abcdef") || strings.Contains(f.Evidence, "1234567890abcdef") || strings.Contains(f.Remediation, "1234567890abcdef") {
			t.Fatalf("leaked raw secret in finding %+v", f)
		}
		for _, tag := range []string{"uvx_range", "uvx_exact", "uvx_secret", "npx_caret", "npx_main", "npx_space", "npx_git_main", "npx_exact", "env_clean", "env_dirty"} {
			if strings.Contains(f.Message, `"`+tag+`"`) {
				seen[tag] = true
			}
		}
	}
	for _, want := range []string{"uvx_range", "uvx_secret", "npx_caret", "npx_main", "npx_space", "npx_git_main", "env_dirty"} {
		if !seen[want] {
			t.Errorf("expected finding for %s, findings=%+v", want, rep.Findings)
		}
	}
	for _, clean := range []string{"uvx_exact", "npx_exact", "env_clean"} {
		if seen[clean] {
			t.Errorf("unexpected finding for clean server %s", clean)
		}
	}
}

func TestWave55EncodeSARIFWindowsURI(t *testing.T) {
	got := encodeSARIFURI(`C:\my dir\mcp #1.json`)
	want := "file:///C:/my%20dir/mcp%20%231.json"
	if got != want {
		t.Fatalf("encodeSARIFURI = %q, want %q", got, want)
	}
	var buf bytes.Buffer
	err := WriteSARIF(&buf, Report{
		Version: "0.5.0",
		Findings: []Finding{
			{RuleID: "MCPG-004", Severity: "high", File: `C:\my dir\mcp #1.json`, Line: 2, Message: "m", Evidence: "e"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("SARIF missing %q: %s", want, buf.String())
	}
}
