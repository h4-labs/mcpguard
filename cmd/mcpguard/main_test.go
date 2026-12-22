package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/h4-labs/mcpguard/audit"
)

func TestCLI_Version(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"version"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "mcpguard v"+audit.Version) {
		t.Fatalf("unexpected version output: %q", out.String())
	}
}

func TestCLI_AuditFormatsAndFailOn(t *testing.T) {
	vulnDir := filepath.Join("..", "..", "audit", "testdata", "vuln")
	cleanDir := filepath.Join("..", "..", "audit", "testdata", "clean")

	t.Run("text vuln fails high", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := run([]string{"audit", "--format", "text", "--fail-on", "high", vulnDir}, &out, &errBuf)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1 (stderr=%s)", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "MCPG-001") || !strings.Contains(out.String(), "[REDACTED]") {
			t.Fatalf("unexpected text output:\n%s", out.String())
		}
	})

	t.Run("json with fail-on none exits 0", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := run([]string{"audit", "--format", "json", "--fail-on", "none", vulnDir}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr=%s)", code, errBuf.String())
		}
		var rep audit.Report
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("invalid json: %v", err)
		}
		if len(rep.Findings) == 0 {
			t.Fatal("expected findings in json report")
		}
	})

	t.Run("sarif writes to --out", func(t *testing.T) {
		outFile := filepath.Join(t.TempDir(), "results.sarif")
		var out, errBuf bytes.Buffer
		code := run([]string{"audit", "--format", "sarif", "--fail-on", "none", "--out", outFile, vulnDir}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr=%s)", code, errBuf.String())
		}
		data, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatalf("read sarif file: %v", err)
		}
		if !strings.Contains(string(data), `"version": "2.1.0"`) {
			t.Fatalf("missing SARIF 2.1.0 version in %s", string(data))
		}
	})

	t.Run("clean exits 0", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := run([]string{"audit", cleanDir}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (out=%s stderr=%s)", code, out.String(), errBuf.String())
		}
		if !strings.Contains(out.String(), "0 findings") {
			t.Fatalf("unexpected clean output: %q", out.String())
		}
	})

	t.Run("invalid flags return 2", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := run([]string{"audit", "--format", "xml", cleanDir}, &out, &errBuf); code != 2 {
			t.Fatalf("exit code = %d, want 2", code)
		}
		if code := run([]string{"audit", "--fail-on", "critical", cleanDir}, &out, &errBuf); code != 2 {
			t.Fatalf("exit code = %d, want 2", code)
		}
	})

	t.Run("help unknown noargs and discover", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := run(nil, &out, &errBuf); code != 2 {
			t.Fatalf("no args exit code = %d, want 2", code)
		}
		if code := run([]string{"bogus"}, &out, &errBuf); code != 2 {
			t.Fatalf("unknown cmd exit code = %d, want 2", code)
		}
		if code := run([]string{"help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "mcpguard audit") {
			t.Fatalf("help failed: code=%d out=%q", code, out.String())
		}
		out.Reset()
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		origWD, _ := os.Getwd()
		_ = os.Chdir(home)
		defer func() { _ = os.Chdir(origWD) }()
		if code := run([]string{"audit", "--discover"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "no local MCP") {
			t.Fatalf("discover empty failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
	})

	t.Run("fail-on medium and low", func(t *testing.T) {
		for _, sev := range []string{"medium", "low"} {
			var out, errBuf bytes.Buffer
			if code := run([]string{"audit", "--fail-on", sev, vulnDir}, &out, &errBuf); code != 1 {
				t.Fatalf("fail-on %s on vulnDir: code=%d, want 1", sev, code)
			}
		}
	})
}
