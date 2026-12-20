package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/h4-labs/mcpguard/audit"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "mcpguard v%s\n", audit.Version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "audit":
		return runAudit(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "mcpguard: unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)

	discover := fs.Bool("discover", false, "Discover and scan standard local MCP client configuration files")
	format := fs.String("format", "text", "Output format: text, json, sarif")
	failOn := fs.String("fail-on", "high", "Exit 1 when findings meet severity: high, medium, low, none")
	outPath := fs.String("out", "", "Write output to file instead of stdout")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	fmtName := strings.ToLower(*format)
	if fmtName != "text" && fmtName != "json" && fmtName != "sarif" {
		fmt.Fprintf(stderr, "mcpguard audit: invalid --format %q (use text, json, or sarif)\n", *format)
		return 2
	}

	failRank, ok := parseFailOn(*failOn)
	if !ok {
		fmt.Fprintf(stderr, "mcpguard audit: invalid --fail-on %q (use high, medium, low, or none)\n", *failOn)
		return 2
	}

	targets := fs.Args()
	if *discover {
		targets = append(targets, audit.DiscoverConfigs()...)
	}
	if len(targets) == 0 {
		if *discover {
			fmt.Fprintln(stdout, "mcpguard: no local MCP client configurations found")
			return 0
		}
		targets = []string{"."}
	}

	report, err := audit.ScanPaths(targets)
	if err != nil {
		fmt.Fprintf(stderr, "mcpguard audit: %v\n", err)
		return 2
	}

	var buf bytes.Buffer
	switch fmtName {
	case "json":
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "mcpguard audit: encode json: %v\n", err)
			return 2
		}
	case "sarif":
		if err := audit.WriteSARIF(&buf, report); err != nil {
			fmt.Fprintf(stderr, "mcpguard audit: encode sarif: %v\n", err)
			return 2
		}
	default:
		writeTextReport(&buf, report)
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, buf.Bytes(), 0o600); err != nil {
			fmt.Fprintf(stderr, "mcpguard audit: write %s: %v\n", *outPath, err)
			return 2
		}
	} else {
		_, _ = stdout.Write(buf.Bytes())
	}

	if failRank > 0 {
		for _, f := range report.Findings {
			if audit.SeverityRank(f.Severity) >= failRank {
				return 1
			}
		}
	}
	return 0
}

func parseFailOn(s string) (int, bool) {
	switch strings.ToLower(s) {
	case "high":
		return 3, true
	case "medium":
		return 2, true
	case "low":
		return 1, true
	case "none":
		return 0, true
	default:
		return 0, false
	}
}

func writeTextReport(w io.Writer, report audit.Report) {
	if len(report.Findings) == 0 {
		fmt.Fprintf(w, "mcpguard v%s: 0 findings across %d scanned file(s)\n", report.Version, report.ScannedFiles)
		return
	}
	fmt.Fprintf(w, "mcpguard v%s: %d finding(s) across %d scanned file(s)\n\n", report.Version, len(report.Findings), report.ScannedFiles)
	for _, f := range report.Findings {
		fmt.Fprintf(w, "[%s] %s (%s) %s:%d\n", strings.ToUpper(f.Severity), f.RuleID, f.CWE, f.File, f.Line)
		fmt.Fprintf(w, "  %s\n", f.Message)
		fmt.Fprintf(w, "  evidence: %s\n", f.Evidence)
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  mcpguard audit [--discover] [--format text|json|sarif] [--fail-on high|medium|low|none] [--out file] [path...]")
	fmt.Fprintln(w, "  mcpguard version")
}
