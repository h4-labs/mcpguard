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
}
