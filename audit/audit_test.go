package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanPaths_VulnFixtures(t *testing.T) {
	report, err := ScanPaths([]string{filepath.Join("testdata", "vuln")})
	if err != nil {
		t.Fatalf("ScanPaths: %v", err)
	}
	if report.ScannedFiles != 2 {
		t.Fatalf("ScannedFiles = %d, want 2", report.ScannedFiles)
	}

	gotRules := map[string]bool{}
	for _, f := range report.Findings {
		gotRules[f.RuleID] = true
		if strings.Contains(f.Evidence, "sk-mcpguard-synthetic-dummy") {
			t.Fatalf("secret leaked in finding evidence: %+v", f)
		}
	}

	for _, want := range []string{"MCPG-001", "MCPG-002", "MCPG-003", "MCPG-004", "MCPG-005", "MCPG-006"} {
		if !gotRules[want] {
			t.Errorf("expected rule %s to fire on testdata/vuln; got %v", want, report.Findings)
		}
	}

	var sarifBuf bytes.Buffer
	if err := WriteSARIF(&sarifBuf, report); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}
	if strings.Contains(sarifBuf.String(), "sk-mcpguard-synthetic-dummy") {
		t.Fatal("secret leaked in SARIF output")
	}

	var parsed struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsed.Version != "2.1.0" || len(parsed.Runs) != 1 {
		t.Fatalf("unexpected SARIF envelope: version=%q runs=%d", parsed.Version, len(parsed.Runs))
	}
	if parsed.Runs[0].Tool.Driver.Name != "mcpguard" || len(parsed.Runs[0].Tool.Driver.Rules) != len(Rules()) {
		t.Fatalf("unexpected SARIF driver metadata: %+v", parsed.Runs[0].Tool.Driver)
	}
	if len(parsed.Runs[0].Results) != len(report.Findings) {
		t.Fatalf("SARIF results = %d, want %d", len(parsed.Runs[0].Results), len(report.Findings))
	}
}

func TestScanPaths_CleanFixtures(t *testing.T) {
	report, err := ScanPaths([]string{filepath.Join("testdata", "clean")})
	if err != nil {
		t.Fatalf("ScanPaths: %v", err)
	}
	if report.ScannedFiles != 2 {
		t.Fatalf("ScannedFiles = %d, want 2", report.ScannedFiles)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("expected 0 findings on clean fixtures, got %+v", report.Findings)
	}
}

func TestScanPaths_AdditionalPatternsAndRedaction(t *testing.T) {
	dir := t.TempDir()
	fakeGH := "ghp_" + strings.Repeat("a", 32)
	fakeAWS := "AKIA" + "0123456789ABCDEF"
	cfg := `{
  "servers": {
    "py-tool": {
      "command": "uvx",
      "args": ["mcp-server-demo"],
      "env": { "GH_TOKEN": "` + fakeGH + `" },
      "headers": { "Authorization": "` + fakeAWS + `" }
    }
  }
}`
	if err := os.WriteFile(filepath.Join(dir, "mcp.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	src := `export function check(dir: string, resolved: string, realResolved: string) {
  return isAncestorDir(dir, resolved) || isAncestorDir(dir, realResolved);
}
export function run() {
  return spawn("echo", ["hi"], { shell: true });
}
`
	if err := os.WriteFile(filepath.Join(dir, "guard.ts"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := ScanPaths([]string{dir})
	if err != nil {
		t.Fatalf("ScanPaths: %v", err)
	}
	rawJSON, _ := json.Marshal(report)
	if strings.Contains(string(rawJSON), fakeGH) || strings.Contains(string(rawJSON), fakeAWS) {
		t.Fatal("credential value leaked in JSON report")
	}

	seen := map[string]int{}
	for _, f := range report.Findings {
		seen[f.RuleID]++
	}
	if seen["MCPG-001"] != 1 || seen["MCPG-003"] != 2 || seen["MCPG-004"] != 2 {
		t.Fatalf("unexpected rule counts %v: %+v", seen, report.Findings)
	}

	// uvx --from / --from= must inspect the source spec rather than skipping to the script name.
	uvxDir := t.TempDir()
	uvxCfg := `{
  "mcpServers": {
    "mutable-from": { "command": "uvx", "args": ["--from", "git+https://github.com/org/repo", "srv"] },
    "mutable-eq": { "command": "uvx", "args": ["--from=evil-mcp", "srv"] },
    "pinned-from": { "command": "uvx", "args": ["--from=git+https://github.com/org/repo@0123456789abcdef", "srv"] }
  }
}`
	if err := os.WriteFile(filepath.Join(uvxDir, "mcp.json"), []byte(uvxCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	uvxRep, err := ScanPaths([]string{uvxDir})
	if err != nil {
		t.Fatalf("ScanPaths uvx: %v", err)
	}
	if len(uvxRep.Findings) != 2 {
		t.Fatalf("expected 2 MCPG-003 findings on mutable uvx --from, got %+v", uvxRep.Findings)
	}
	// UTF-8 safe evidence truncation.
	tr := truncateEvidence(strings.Repeat("é", 130))
	if !strings.HasSuffix(tr, "...") || len([]rune(tr)) != 120 {
		t.Fatalf("unexpected UTF-8 truncation: runes=%d str=%q", len([]rune(tr)), tr)
	}
	// Underscore-adjacent hf_/pypi- tokens must still trigger MCPG-004 and redact.
	hfTok := "hf_" + strings.Repeat("aB3cD4", 6)
	if !containsCredential("drop_"+hfTok+".env") || strings.Contains(truncateEvidence("drop_"+hfTok), hfTok) {
		t.Fatal("underscore-adjacent hf_ token bypassed detection or redaction")
	}

	// Regression (dogfood FP): same-origin relative fetch("/api/...") must NOT trigger MCPG-002,
	// while protocol-relative fetch("//evil.example/x") and dynamic fetch(url) MUST still fire.
	fpDir := t.TempDir()
	js := `async function ui() {
  await fetch("/api/snapshot");
  await fetch("./status.json");
  await fetch("//evil.example/x");
  await fetch(dynamicUrl);
}
`
	if err := os.WriteFile(filepath.Join(fpDir, "app.js"), []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	goFile := `package demo
import "regexp"
var re = regexp.MustCompile("--no-sandbox")
var meta = RuleMetadata{
	Description: "avoid shell: true and --no-sandbox",
}
var args = []string{"--no-sandbox"}
`
	if err := os.WriteFile(filepath.Join(fpDir, "rules.go"), []byte(goFile), 0o600); err != nil {
		t.Fatal(err)
	}
	fpRep, err := ScanPaths([]string{fpDir})
	if err != nil {
		t.Fatal(err)
	}
	var m2, m3 int
	for _, f := range fpRep.Findings {
		if f.RuleID == "MCPG-002" {
			m2++
		}
		if f.RuleID == "MCPG-003" {
			m3++
		}
	}
	if m2 != 2 || m3 != 1 {
		t.Fatalf("expected 2 MCPG-002 (//host + dynamicUrl) and 1 MCPG-003 (real args slice), got m2=%d m3=%d findings=%+v", m2, m3, fpRep.Findings)
	}
}

func TestDiscoverConfigs_FindsModernAgentPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	paths := []string{
		filepath.Join(home, ".cursor", "mcp.json"),
		filepath.Join(home, ".claude.json"),
		filepath.Join(home, ".config", "opencode", "opencode.json"),
		filepath.Join(home, ".kiro", "settings", "mcp.json"),
		filepath.Join(home, ".trae", "mcp.json"),
		filepath.Join(home, ".aws", "amazonq", "mcp.json"),
	}
	for _, p := range paths {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	found := DiscoverConfigs()
	foundSet := map[string]bool{}
	for _, f := range found {
		foundSet[filepath.Clean(f)] = true
	}
	for _, p := range paths {
		if !foundSet[filepath.Clean(p)] {
			t.Errorf("expected DiscoverConfigs to find %s; got %v", p, found)
		}
	}
}
