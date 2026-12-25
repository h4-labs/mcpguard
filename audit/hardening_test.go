package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAudit_FloatingNpxTagsAndExtendedSecretPrefixes(t *testing.T) {
	dir := t.TempDir()
	// Build synthetic token-like strings at runtime so no key-like literals sit in git history.
	synth := map[string]string{
		"GHR":     "gh" + "r_" + "1234567890abcdefghijklmnop",
		"STS":     "AS" + "IA" + "1234567890ABCDEF",
		"STRIPE":  "sk" + "_live_" + strings.Repeat("0", 24),
		"NPM_VAR": "npm_lifecycle_event_name_long_var",
		"HF":      "hf" + "_" + "0123456789abcdefghijklmnop",
	}
	cfgObj := map[string]any{
		"mcpServers": map[string]any{
			"floating": map[string]any{
				"command": "npx",
				"args":    []string{"-y", "@example/mcp-server@latest"},
				"env":     synth,
			},
			"pinned": map[string]any{
				"command": "npx",
				"args":    []string{"-y", "@example/mcp-server@1.2.3"},
			},
			"pinned_via_p": map[string]any{
				"command": "npx",
				"args":    []string{"-y", "-p", "@example/mcp-server@1.2.3", "mcp-server-bin"},
			},
			"floating_via_pkg": map[string]any{
				"command": "npx",
				"args":    []string{"-y", "--package=@example/tool@next", "tool-bin"},
			},
		},
	}
	b, err := json.MarshalIndent(cfgObj, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "mcp.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanPaths([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	var sawFloating, sawFloatingPkg, sawPinnedFP, sawPinnedPFP bool
	secrets := map[string]bool{}
	for _, f := range rep.Findings {
		if f.RuleID == "MCPG-003" && strings.Contains(f.Message, `"floating"`) {
			sawFloating = true
			if strings.Contains(f.Remediation, "@latest@") {
				t.Fatalf("remediation must strip floating tag: %s", f.Remediation)
			}
		}
		if f.RuleID == "MCPG-003" && strings.Contains(f.Message, `"floating_via_pkg"`) && strings.Contains(f.Message, "@example/tool@next") {
			sawFloatingPkg = true
		}
		if f.RuleID == "MCPG-003" && strings.Contains(f.Message, `"pinned"`) {
			sawPinnedFP = true
		}
		if f.RuleID == "MCPG-003" && strings.Contains(f.Message, `"pinned_via_p"`) {
			sawPinnedPFP = true
		}
		if f.RuleID == "MCPG-004" {
			secrets[f.Evidence] = true
			if strings.Contains(f.Message, "NPM_VAR") {
				t.Fatalf("unexpected FP on env var name string: %+v", f)
			}
		}
	}
	if !sawFloating || !sawFloatingPkg || sawPinnedFP || sawPinnedPFP {
		t.Fatalf("unexpected npx pinning results (float=%v floatPkg=%v pinFP=%v pinPFP=%v); findings=%+v", sawFloating, sawFloatingPkg, sawPinnedFP, sawPinnedPFP, rep.Findings)
	}
	for _, want := range []string{"env.GHR=[REDACTED]", "env.STS=[REDACTED]", "env.STRIPE=[REDACTED]", "env.HF=[REDACTED]"} {
		if !secrets[want] {
			t.Errorf("expected %s finding, got %v", want, secrets)
		}
	}
}

func TestWriteSARIF_PercentEncodesSpecialURIChars(t *testing.T) {
	rep := Report{
		Version: "0.5.0",
		Findings: []Finding{{
			RuleID:   "MCPG-003",
			Severity: "high",
			File:     `C:\tmp\my dir\mcp#1.json`,
			Line:     2,
			Message:  "unpinned",
			Evidence: "cmd=npx",
		}},
	}
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, rep); err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	got := parsed.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI
	want := "file:///C:/tmp/my%20dir/mcp%231.json"
	if got != want {
		t.Fatalf("got URI %q, want %q", got, want)
	}
}
