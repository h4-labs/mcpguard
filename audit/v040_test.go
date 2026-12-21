package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestScanMCPConfigV040VectorsAndClean(t *testing.T) {
	dir := t.TempDir()

	// 1. OpenCode `mcp` schema with array command (unpinned npx) + secret in args
	opencodePath := filepath.Join(dir, "opencode.json")
	opencodeJSON := `{
  "mcp": {
    "unpinned-array": {
      "type": "local",
      "command": ["npx", "-y", "@example/opencode-tool"]
    },
    "arg-secret": {
      "type": "local",
      "command": ["node", "server.js", "--api-key=sk-proj-ARGCANARY1234567890ABCDEFGH"]
    },
    "pinned-clean": {
      "type": "local",
      "command": ["npx", "-y", "@example/opencode-tool@1.2.3", "--token=${API_TOKEN}"]
    }
  }
}`
	if err := os.WriteFile(opencodePath, []byte(opencodeJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Claude Code `~/.claude.json` with project-scoped mcpServers + URL query secret
	claudePath := filepath.Join(dir, "claude.json")
	claudeJSON := `{
  "mcpServers": {
    "clean-remote": {
      "type": "http",
      "url": "https://mcp.example.test/v1",
      "headers": {
        "Authorization": "Bearer ${MCP_TOKEN}"
      }
    }
  },
  "projects": {
    "/srv/app": {
      "mcpServers": {
        "proj-url-secret": {
          "type": "http",
          "url": "https://mcp.example.test/sse?token=ghp_URLCANARY1234567890ABCDEFGHIJ"
        },
        "proj-unpinned-uvx": {
          "type": "stdio",
          "command": "uvx",
          "args": ["mcp-demo-server"]
        }
      }
    }
  }
}`
	if err := os.WriteFile(claudePath, []byte(claudeJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := ScanPaths([]string{dir})
	if err != nil {
		t.Fatalf("ScanPaths error: %v", err)
	}

	raw, _ := json.Marshal(report)
	for _, secret := range []string{
		"sk-proj-ARGCANARY1234567890ABCDEFGH",
		"ghp_URLCANARY1234567890ABCDEFGHIJ",
	} {
		if containsSubstr(string(raw), secret) {
			t.Fatalf("raw secret leaked into report: %s", secret)
		}
	}

	want := map[string]int{
		"MCPG-003": 2, // unpinned-array (OpenCode npx array) + proj-unpinned-uvx (Claude project scope)
		"MCPG-004": 2, // arg-secret + proj-url-secret
	}
	got := map[string]int{}
	for _, f := range report.Findings {
		got[f.RuleID]++
		if containsSubstr(f.Message, "pinned-clean") || containsSubstr(f.Message, "clean-remote") {
			t.Fatalf("unexpected false positive on clean server: %+v", f)
		}
	}
	for rule, n := range want {
		if got[rule] != n {
			t.Fatalf("rule %s: got %d findings, want %d; all=%+v", rule, got[rule], n, report.Findings)
		}
	}
	if len(report.Findings) != 4 {
		t.Fatalf("total findings: got %d, want 4; all=%+v", len(report.Findings), report.Findings)
	}
}

func containsSubstr(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexStr(s, sub) >= 0
}

func indexStr(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
