// Package audit provides offline static security checks for MCP client/server
// configurations and source code with zero external dependencies.
package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Version is the mcpguard release version reported by audit outputs and the CLI.
var Version = "0.6.0"

// Finding describes a single static security issue discovered by ScanPaths.
type Finding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	CWE         string `json:"cwe"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Message     string `json:"message"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
}

// RuleMetadata describes a built-in mcpguard audit rule for SARIF and docs.
type RuleMetadata struct {
	ID          string
	Name        string
	Severity    string
	CWE         string
	Description string
	Remediation string
}

// Report holds the results of an audit run.
type Report struct {
	Version      string    `json:"version"`
	Targets      []string  `json:"targets"`
	ScannedFiles int       `json:"scanned_files"`
	Findings     []Finding `json:"findings"`
}

// Rules returns all built-in audit rule definitions in deterministic order.
func Rules() []RuleMetadata {
	return []RuleMetadata{
		{
			ID:          "MCPG-001",
			Name:        "PathContainmentFlaw",
			Severity:    "high",
			CWE:         "CWE-59",
			Description: "Path containment check uses raw startsWith(baseDir) without a trailing separator or short-circuits realpath resolution with logical OR.",
			Remediation: "Resolve both root and target via fs.realpathSync/filepath.EvalSymlinks and check path.relative(realRoot, realTarget) (or require trailing separator).",
		},
		{
			ID:          "MCPG-002",
			Name:        "UncheckedOutboundFetch",
			Severity:    "high",
			CWE:         "CWE-918",
			Description: "Outbound HTTP fetch omits redirect: \"manual\"/\"error\" or relies on a literal-only private-host check without DNS resolution/pinning.",
			Remediation: "Use redirect: \"manual\" with per-hop URL/IP validation or a pinned DNS dispatcher (e.g., undici Agent or mcpguard.SafeHTTPClient).",
		},
		{
			ID:          "MCPG-003",
			Name:        "UnsafeExecutionOrUnpinnedPackage",
			Severity:    "high",
			CWE:         "CWE-78",
			Description: "Shell execution (shell: true / --no-sandbox) or unpinned npx/uvx MCP server package execution without an explicit version pin.",
			Remediation: "Avoid shell: true and --no-sandbox; pin MCP server packages to an exact immutable version (e.g., pkg@1.2.3 or pkg==1.2.3).",
		},
		{
			ID:          "MCPG-004",
			Name:        "HardcodedCredentialInMCPConfig",
			Severity:    "high",
			CWE:         "CWE-798",
			Description: "MCP configuration embeds a hardcoded API token or credential directly inside env or headers.",
			Remediation: "Move secrets out of committed JSON configs into environment variables or a secret store and rotate exposed credentials.",
		},
		{
			ID:          "MCPG-005",
			Name:        "WildcardNetworkBind",
			Severity:    "medium",
			CWE:         "CWE-668",
			Description: "HTTP server binds all network interfaces (0.0.0.0, ::, or listen(port) without host), exposing local MCP endpoints to the LAN.",
			Remediation: "Bind explicitly to 127.0.0.1 or ::1 unless remote access is authenticated and intended.",
		},
		{
			ID:          "MCPG-006",
			Name:        "UnfilteredFrontMatterMerge",
			Severity:    "high",
			CWE:         "CWE-94",
			Description: "Parsed YAML front-matter is merged directly into runtime config via Object.assign or object spread without an allowlist.",
			Remediation: "Copy only an explicit allowlist of presentation-safe keys from untrusted front-matter.",
		},
		{
			ID:          "MCPG-007",
			Name:        "HiddenUnicodeSmuggling",
			Severity:    "high",
			CWE:         "CWE-116",
			Description: "MCP configuration contains invisible zero-width, bidi control, or Unicode Tag Plane characters (skipping legitimate emoji sequences).",
			Remediation: "Remove hidden Unicode control characters and inspect any decoded tag-plane instructions before loading the configuration.",
		},
		{
			ID:          "MCPG-008",
			Name:        "SSRFOrIMDSInMCPConfig",
			Severity:    "high",
			CWE:         "CWE-918",
			Description: "MCP endpoint URL uses a dangerous scheme (file/gopher/dict/ftp/ldap), targets cloud metadata (IMDS), or encodes a non-public IP in alternate notation.",
			Remediation: "Restrict MCP endpoints to trusted HTTPS (or canonical localhost during local development) and never point clients at IMDS or non-HTTP schemes.",
		},
	}
}

var (
	skipDirs = map[string]bool{
		".git":         true,
		"node_modules": true,
		"vendor":       true,
		"dist":         true,
		"build":        true,
		"target":       true,
		"__pycache__":  true,
		".venv":        true,
	}

	sourceExts = map[string]bool{
		".ts":  true,
		".tsx": true,
		".js":  true,
		".mjs": true,
		".cjs": true,
		".go":  true,
		".py":  true,
	}

	jsTSExts = map[string]bool{
		".ts":  true,
		".tsx": true,
		".js":  true,
		".mjs": true,
		".cjs": true,
	}

	maxFileSize = int64(2 << 20) // 2 MiB

	// MCPG-001 patterns
	reStartsWithBase = regexp.MustCompile(`\.startsWith\(\s*(?:baseDir|rootDir|allowedDir|inputDir|realRoot)\s*\)`)
	reOrShortCircuit = regexp.MustCompile(`isAncestorDir\([^)]*\)\s*\|\|`)

	// MCPG-002 patterns
	reFetchCall        = regexp.MustCompile(`\bfetch\s*\(`)
	reRelativeFetch    = regexp.MustCompile(`\bfetch\s*\(\s*["'\x60](?:/(?:[^/"'\x60]|$)|\.\.?/)`)
	reSafeRedirect     = regexp.MustCompile(`redirect\s*:\s*["'\x60](?:manual|error)["'\x60]`)
	reLiteralHostCheck = regexp.MustCompile(`func(?:tion)?\s+isPrivateOrLoopbackHost\b`)
	reDNSPinRef        = regexp.MustCompile(`(?:dns\.lookup|node:dns|undici|lookup\s*\(|SafeHTTPClient|safeFetch)`)

	// MCPG-003 patterns
	reShellTrue  = regexp.MustCompile(`shell\s*:\s*true\b`)
	reNoSandbox  = regexp.MustCompile(`--no-sandbox`)
	reNpxVersion = regexp.MustCompile(`^(@[^/]+/[^@]+|[^@]+)@.+$`)
	reUvxVersion = regexp.MustCompile(`^[^=<>!~?\s]+==[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	rePureEnvRef = regexp.MustCompile(`^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$`)

	// MCPG-004 credential patterns
	credentialPatterns = []*regexp.Regexp{
		regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`),
		regexp.MustCompile(`[sr]k_(?:live|test)_[A-Za-z0-9]{16,}`),
		regexp.MustCompile(`gh[oprsu]_[A-Za-z0-9]{20,}`),
		regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`),
		regexp.MustCompile(`glpat-[A-Za-z0-9_-]{20,}`),
		regexp.MustCompile(`xox[abeprs]-[A-Za-z0-9-]{10,}`),
		regexp.MustCompile(`(?:AK|AS)IA[0-9A-Z]{16}`),
		regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`),
		regexp.MustCompile(`(?:^|[^A-Za-z0-9])((?:gsk_|hf_|npm_)[A-Za-z0-9]{20,})`),
		regexp.MustCompile(`(?:^|[^A-Za-z0-9])(pypi-[A-Za-z0-9_-]{20,})`),
		regexp.MustCompile(`(?:^|[^A-Za-z0-9])(SG\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{16,})`),
		regexp.MustCompile(`(?i)Bearer\s+eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`),
	}

	// MCPG-005 patterns
	reWildcardBind = regexp.MustCompile(`["'\x60](?:0\.0\.0\.0|::)["'\x60]`)
	reListenNoHost = regexp.MustCompile(`\.listen\(\s*(?:this\.)?(?:port|PORT|\d{2,5})\s*(?:,\s*(?:\(|function|[A-Za-z_]))?`)

	// MCPG-006 patterns
	reObjectAssignFM = regexp.MustCompile(`Object\.assign\([^)]*(?:frontMatter|frontmatter|front_matter)`)
	reSpreadFM       = regexp.MustCompile(`\{\s*\.\.\.\s*(?:config|opts|options)\s*,\s*\.\.\.\s*(?:frontMatter|frontmatter|front_matter)`)
)

// ScanPaths scans files and directories recursively and returns a deterministic Report.
func ScanPaths(paths []string) (Report, error) {
	report := Report{
		Version:  Version,
		Targets:  append([]string(nil), paths...),
		Findings: []Finding{},
	}

	seen := map[string]bool{}
	for _, root := range paths {
		info, err := os.Stat(root)
		if err != nil {
			return report, fmt.Errorf("stat %s: %w", root, err)
		}
		if !info.IsDir() {
			clean := filepath.Clean(root)
			if !seen[clean] {
				seen[clean] = true
				if err := scanFile(clean, &report); err != nil {
					return report, err
				}
			}
			continue
		}
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			clean := filepath.Clean(p)
			if seen[clean] {
				return nil
			}
			seen[clean] = true
			return scanFile(clean, &report)
		})
		if err != nil {
			return report, err
		}
	}

	sort.Slice(report.Findings, func(i, j int) bool {
		a, b := report.Findings[i], report.Findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})

	return report, nil
}

func scanFile(path string, report *Report) error {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".json" && ext != ".toml" && !sourceExts[ext] {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileSize {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(data)) > maxFileSize {
		return nil
	}
	// Skip binary files containing NUL bytes.
	for _, b := range data {
		if b == 0 {
			return nil
		}
	}

	report.ScannedFiles++
	normPath := filepath.ToSlash(path)

	if ext == ".json" {
		scanMCPConfig(normPath, data, report)
		return nil
	}
	if ext == ".toml" {
		scanCodexTOMLConfig(normPath, string(data), report)
		return nil
	}
	scanSource(normPath, ext, string(data), report)
	return nil
}

func scanSource(path, ext, content string, report *Report) {
	lines := strings.Split(content, "\n")
	hasDNSPinning := reDNSPinRef.MatchString(content)

	for i, rawLine := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || isCommentLine(trimmed, ext) {
			continue
		}

		// MCPG-001: raw startsWith(baseDir) or || short-circuit around realpath
		if reStartsWithBase.MatchString(rawLine) && !strings.Contains(rawLine, "path.sep") && !strings.Contains(rawLine, "filepath.Separator") {
			report.Findings = append(report.Findings, Finding{
				RuleID:      "MCPG-001",
				Severity:    "high",
				CWE:         "CWE-59",
				File:        path,
				Line:        lineNum,
				Message:     "Prefix check startsWith(baseDir) lacks a trailing path separator and allows sibling-directory traversal",
				Evidence:    truncateEvidence(trimmed),
				Remediation: "Canonicalize both root and candidate with realpathSync/EvalSymlinks and validate with path.relative() or a trailing path separator.",
			})
		} else if reOrShortCircuit.MatchString(rawLine) {
			report.Findings = append(report.Findings, Finding{
				RuleID:      "MCPG-001",
				Severity:    "high",
				CWE:         "CWE-59",
				File:        path,
				Line:        lineNum,
				Message:     "Logical OR short-circuits canonical symlink check when checking allowed directory ancestry",
				Evidence:    truncateEvidence(trimmed),
				Remediation: "Require realpath-resolved target to reside strictly inside realpath-resolved root before allowing access.",
			})
		}

		// MCPG-002: outbound fetch without redirect: manual/error, or literal-only host filter
		// Skip same-origin literal relative fetches (e.g. fetch("/api/status")); still flag "//host", variables, and absolute URLs.
		if jsTSExts[ext] {
			if reFetchCall.MatchString(rawLine) && !reRelativeFetch.MatchString(rawLine) && !hasSafeRedirectNearby(lines, i, 8) && !strings.Contains(rawLine, "safeFetch") && !strings.Contains(rawLine, "fetchValidated") {
				report.Findings = append(report.Findings, Finding{
					RuleID:      "MCPG-002",
					Severity:    "high",
					CWE:         "CWE-918",
					File:        path,
					Line:        lineNum,
					Message:     "Outbound fetch() omits explicit redirect: \"manual\" or \"error\" handling",
					Evidence:    truncateEvidence(trimmed),
					Remediation: "Set redirect: \"manual\" and re-validate every redirect hop against private/loopback/metadata IP ranges, or use safeFetch.",
				})
			}
			if reLiteralHostCheck.MatchString(rawLine) && !hasDNSPinning {
				report.Findings = append(report.Findings, Finding{
					RuleID:      "MCPG-002",
					Severity:    "high",
					CWE:         "CWE-918",
					File:        path,
					Line:        lineNum,
					Message:     "isPrivateOrLoopbackHost appears to check literals only with no DNS resolution or pinned dispatcher in this file",
					Evidence:    truncateEvidence(trimmed),
					Remediation: "Resolve DNS inside an undici Agent connect.lookup handler and reject any private, loopback, link-local, or special-use IP.",
				})
			}
		}

		// MCPG-003: shell: true or --no-sandbox (skip Go rule-definition strings/regex literals)
		isGoRuleMeta := ext == ".go" && (strings.Contains(rawLine, "regexp.MustCompile") ||
			strings.HasPrefix(trimmed, "Description:") ||
			strings.HasPrefix(trimmed, "Remediation:") ||
			strings.HasPrefix(trimmed, "Message:") ||
			strings.HasPrefix(trimmed, "Title:"))
		if !isGoRuleMeta && (reShellTrue.MatchString(rawLine) || reNoSandbox.MatchString(rawLine)) {
			report.Findings = append(report.Findings, Finding{
				RuleID:      "MCPG-003",
				Severity:    "high",
				CWE:         "CWE-78",
				File:        path,
				Line:        lineNum,
				Message:     "Unsafe subprocess execution option (shell: true or --no-sandbox) detected",
				Evidence:    truncateEvidence(trimmed),
				Remediation: "Invoke executables directly with argument arrays (shell: false) and keep browser/OS sandboxing enabled.",
			})
		}

		// MCPG-005: wildcard bind or listen(port) without explicit loopback host
		if reWildcardBind.MatchString(rawLine) && (strings.Contains(rawLine, "listen") || strings.Contains(rawLine, "host") || strings.Contains(rawLine, "Host") || strings.Contains(rawLine, "Addr")) {
			report.Findings = append(report.Findings, Finding{
				RuleID:      "MCPG-005",
				Severity:    "medium",
				CWE:         "CWE-668",
				File:        path,
				Line:        lineNum,
				Message:     "Server binds to wildcard address (0.0.0.0 or ::) rather than loopback",
				Evidence:    truncateEvidence(trimmed),
				Remediation: "Bind explicitly to 127.0.0.1 or ::1 unless remote network access is authenticated and required.",
			})
		} else if jsTSExts[ext] && reListenNoHost.MatchString(rawLine) && !strings.Contains(rawLine, "127.0.0.1") && !strings.Contains(rawLine, "localhost") && !strings.Contains(rawLine, "::1") {
			report.Findings = append(report.Findings, Finding{
				RuleID:      "MCPG-005",
				Severity:    "medium",
				CWE:         "CWE-668",
				File:        path,
				Line:        lineNum,
				Message:     "HTTP server listen() omits an explicit loopback host and may bind all interfaces",
				Evidence:    truncateEvidence(trimmed),
				Remediation: "Pass '127.0.0.1' explicitly (e.g., server.listen(port, '127.0.0.1')).",
			})
		}

		// MCPG-006: unfiltered YAML front-matter merge into runtime config
		if jsTSExts[ext] && (reObjectAssignFM.MatchString(rawLine) || reSpreadFM.MatchString(rawLine)) {
			report.Findings = append(report.Findings, Finding{
				RuleID:      "MCPG-006",
				Severity:    "high",
				CWE:         "CWE-94",
				File:        path,
				Line:        lineNum,
				Message:     "Untrusted front-matter object merged directly into runtime configuration without an allowlist",
				Evidence:    truncateEvidence(trimmed),
				Remediation: "Allowlist only presentation-safe keys from front-matter before merging into runtime configuration.",
			})
		}
	}
}

func scanCodexTOMLConfig(path, src string, report *Report) {
	servers := parseCodexTOML(src)
	if len(servers) == 0 {
		return
	}
	lines := splitLines(src)
	serverNames := make([]string, 0, len(servers))
	for name := range servers {
		serverNames = append(serverNames, name)
	}
	sort.Strings(serverNames)
	for _, name := range serverNames {
		evaluateParsedServer(path, lines, servers[name], report)
	}
}

func scanMCPConfig(path string, data []byte, report *Report) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return
	}
	lines := splitLines(string(data))

	// Top-level MCP server maps across Claude/Cursor/VS Code (mcpServers/servers),
	// OpenCode (mcp), and Zed (context_servers).
	for _, sectionKey := range []string{"mcpServers", "servers", "mcp", "context_servers"} {
		if v, ok := raw[sectionKey]; ok {
			scanMCPServerMap(path, lines, sectionKey, v, report)
		}
	}

	// Project-scoped MCP server maps inside Claude Code ~/.claude.json (projects.<path>.mcpServers).
	if projectsRaw, ok := raw["projects"]; ok {
		var projects map[string]map[string]json.RawMessage
		if err := json.Unmarshal(projectsRaw, &projects); err == nil {
			projNames := make([]string, 0, len(projects))
			for p := range projects {
				projNames = append(projNames, p)
			}
			sort.Strings(projNames)
			for _, proj := range projNames {
				if v, exists := projects[proj]["mcpServers"]; exists {
					scanMCPServerMap(path, lines, "projects."+proj+".mcpServers", v, report)
				}
			}
		}
	}
}

func scanMCPServerMap(path string, lines []string, _ string, serversRaw json.RawMessage, report *Report) {
	var servers map[string]struct {
		Command     json.RawMessage   `json:"command"`
		Args        []string          `json:"args"`
		URL         string            `json:"url"`
		ServerURL   string            `json:"serverUrl"`
		HTTPURL     string            `json:"httpUrl"`
		Endpoint    string            `json:"endpoint"`
		Env         map[string]string `json:"env"`
		Headers     map[string]string `json:"headers"`
		HTTPHeaders map[string]string `json:"http_headers"`
	}
	if err := json.Unmarshal(serversRaw, &servers); err != nil {
		return
	}

	serverNames := make([]string, 0, len(servers))
	for name := range servers {
		serverNames = append(serverNames, name)
	}
	sort.Strings(serverNames)

	for _, name := range serverNames {
		srv := servers[name]
		cmdRaw, args, nestedEnv := parseCommandSpec(srv.Command, srv.Args)
		env := mergeStringMaps(nestedEnv, srv.Env)
		headers := mergeStringMaps(srv.Headers, srv.HTTPHeaders)
		urlVal := firstNonEmpty(srv.URL, srv.ServerURL, srv.HTTPURL, srv.Endpoint)
		evaluateParsedServer(path, lines, parsedMCPServer{
			name:    name,
			command: cmdRaw,
			args:    args,
			url:     urlVal,
			env:     env,
			headers: headers,
		}, report)
	}
}

func evaluateParsedServer(path string, lines []string, srv parsedMCPServer, report *Report) {
	name := srv.name
	cmdRaw := srv.command
	args := srv.args

	// MCPG-003: unpinned npx / uvx package execution (supports both string, array, and Zed object command)
	cmd := strings.ToLower(filepath.Base(cmdRaw))
	if cmd == "npx" || cmd == "npx.cmd" {
		if pkg := npxPackageArg(args); pkg != "" && !isPinnedNpxPkg(pkg) {
			line := findLineContaining(lines, pkg)
			basePkg := stripFloatingTag(pkg)
			report.Findings = append(report.Findings, Finding{
				RuleID:      "MCPG-003",
				Severity:    "high",
				CWE:         "CWE-78",
				File:        path,
				Line:        line,
				Message:     fmt.Sprintf("MCP server %q runs unpinned npx package %q", name, truncateEvidence(pkg)),
				Evidence:    fmt.Sprintf("command=%s pkg=%s", cmdRaw, truncateEvidence(pkg)),
				Remediation: fmt.Sprintf("Pin %q to an exact version (e.g., %s@<version>) to prevent silent upstream code changes.", truncateEvidence(basePkg), truncateEvidence(basePkg)),
			})
		}
	} else if cmd == "uvx" || cmd == "uvx.exe" {
		if pkg := uvxPackageArg(args); pkg != "" && !reUvxVersion.MatchString(pkg) && !isCommitPinnedGitRef(pkg) {
			line := findLineContaining(lines, truncateArgNeedle(pkg))
			report.Findings = append(report.Findings, Finding{
				RuleID:      "MCPG-003",
				Severity:    "high",
				CWE:         "CWE-78",
				File:        path,
				Line:        line,
				Message:     fmt.Sprintf("MCP server %q runs unpinned uvx package %q", name, truncateEvidence(pkg)),
				Evidence:    fmt.Sprintf("command=%s pkg=%s", cmdRaw, truncateEvidence(pkg)),
				Remediation: fmt.Sprintf("Pin %q to an exact version (e.g., %s==<version>) or commit SHA.", truncateEvidence(pkg), truncateEvidence(pkg)),
			})
		}
	}

	// MCPG-004: hardcoded credentials in env, headers, url, or args (always redacted)
	checkSecretMap(path, lines, name, "env", srv.env, report)
	checkSecretMap(path, lines, name, "headers", srv.headers, report)
	if srv.url != "" && !rePureEnvRef.MatchString(srv.url) && containsCredential(srv.url) {
		line := findLineContaining(lines, srv.url)
		report.Findings = append(report.Findings, Finding{
			RuleID:      "MCPG-004",
			Severity:    "high",
			CWE:         "CWE-798",
			File:        path,
			Line:        line,
			Message:     fmt.Sprintf("MCP server %q embeds a hardcoded credential in url", name),
			Evidence:    "url=[REDACTED]",
			Remediation: "Move authentication tokens out of MCP URL query parameters into secret-backed environment variables or headers.",
		})
	}
	for _, a := range args {
		if rePureEnvRef.MatchString(a) {
			continue
		}
		if containsCredential(a) {
			line := findLineContaining(lines, truncateArgNeedle(a))
			report.Findings = append(report.Findings, Finding{
				RuleID:      "MCPG-004",
				Severity:    "high",
				CWE:         "CWE-798",
				File:        path,
				Line:        line,
				Message:     fmt.Sprintf("MCP server %q embeds a hardcoded credential in args", name),
				Evidence:    "args=[REDACTED]",
				Remediation: "Pass credentials via secret-backed environment variables rather than literal command-line arguments.",
			})
			break
		}
	}

	// MCPG-007: emoji-safe hidden Unicode smuggling and Tag-plane decoding
	checkHiddenUnicodeField(path, lines, name, "name", name, report)
	checkHiddenUnicodeField(path, lines, name, "command", cmdRaw, report)
	for _, a := range args {
		if checkHiddenUnicodeField(path, lines, name, "args", a, report) {
			break
		}
	}
	checkHiddenUnicodeField(path, lines, name, "url", srv.url, report)
	checkHiddenUnicodeMap(path, lines, name, "env", srv.env, report)
	checkHiddenUnicodeMap(path, lines, name, "headers", srv.headers, report)

	// MCPG-008: SSRF / dangerous schemes / cloud IMDS / alternate-encoded non-public IPs
	if reason, risky := classifyMCPURLRisk(srv.url); risky {
		line := findLineContaining(lines, srv.url)
		report.Findings = append(report.Findings, Finding{
			RuleID:      "MCPG-008",
			Severity:    "high",
			CWE:         "CWE-918",
			File:        path,
			Line:        line,
			Message:     fmt.Sprintf("MCP server %q has unsafe endpoint URL: %s", name, reason),
			Evidence:    fmt.Sprintf("url=%s", truncateEvidence(srv.url)),
			Remediation: "Use an explicit HTTPS endpoint (or canonical localhost for local development) and remove metadata or non-HTTP schemes.",
		})
	}
}

func checkHiddenUnicodeField(path string, lines []string, serverName, field, value string, report *Report) bool {
	if value == "" {
		return false
	}
	rep := InspectHiddenUnicode(value)
	if !rep.Detected {
		return false
	}
	line := findLineContaining(lines, value)
	if line == 1 {
		line = findLineContaining(lines, serverName)
	}
	report.Findings = append(report.Findings, Finding{
		RuleID:      "MCPG-007",
		Severity:    "high",
		CWE:         "CWE-116",
		File:        path,
		Line:        line,
		Message:     fmt.Sprintf("MCP server %q contains hidden Unicode control characters in %s", serverName, field),
		Evidence:    formatUnicodeEvidence(rep),
		Remediation: "Remove invisible zero-width, bidi control, or Unicode Tag Plane characters from the configuration entry.",
	})
	return true
}

func checkHiddenUnicodeMap(path string, lines []string, serverName, section string, m map[string]string, report *Report) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if checkHiddenUnicodeField(path, lines, serverName, section+"."+k, m[k], report) {
			continue
		}
		checkHiddenUnicodeField(path, lines, serverName, section+"."+k, k, report)
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func mergeStringMaps(a, b map[string]string) map[string]string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := make(map[string]string, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func parseCommandSpec(raw json.RawMessage, extraArgs []string) (string, []string, map[string]string) {
	if len(raw) == 0 {
		return "", extraArgs, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, extraArgs, nil
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil && len(arr) > 0 {
		combined := append([]string(nil), arr[1:]...)
		combined = append(combined, extraArgs...)
		return arr[0], combined, nil
	}
	// Zed context_servers supports command: { path, args, env }.
	var obj struct {
		Path string            `json:"path"`
		Args []string          `json:"args"`
		Env  map[string]string `json:"env"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil && obj.Path != "" {
		combined := append([]string(nil), obj.Args...)
		combined = append(combined, extraArgs...)
		return obj.Path, combined, obj.Env
	}
	return "", extraArgs, nil
}

func truncateArgNeedle(a string) string {
	if idx := strings.Index(a, "="); idx > 0 {
		return a[:idx+1]
	}
	if len(a) > 12 {
		return a[:12]
	}
	return a
}

func checkSecretMap(path string, lines []string, serverName, section string, m map[string]string, report *Report) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		val := m[k]
		if rePureEnvRef.MatchString(val) {
			continue
		}
		if containsCredential(val) {
			line := findLineContaining(lines, `"`+k+`"`)
			report.Findings = append(report.Findings, Finding{
				RuleID:      "MCPG-004",
				Severity:    "high",
				CWE:         "CWE-798",
				File:        path,
				Line:        line,
				Message:     fmt.Sprintf("MCP server %q embeds a hardcoded credential in %s.%s", serverName, section, k),
				Evidence:    fmt.Sprintf("%s.%s=[REDACTED]", section, k),
				Remediation: "Reference an environment variable instead of hardcoding credentials in MCP JSON config, and rotate the exposed key.",
			})
		}
	}
}

func containsCredential(val string) bool {
	for _, re := range credentialPatterns {
		if re.MatchString(val) {
			return true
		}
	}
	return false
}

func npxPackageArg(args []string) string {
	// Prefer explicit -p/--package specifiers so pinned `npx -p @scope/pkg@1.2.3 bin` does not FP on `bin`.
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "--package=") {
			return strings.TrimPrefix(arg, "--package=")
		}
		if (arg == "--package" || arg == "-p") && i+1 < len(args) {
			return args[i+1]
		}
	}
	return firstPackageArg(args)
}

func uvxPackageArg(args []string) string {
	// Prefer explicit --from specifiers so mutable `uvx --from git+https://... srv` is checked against the source spec.
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "--from=") {
			return strings.TrimPrefix(arg, "--from=")
		}
		if arg == "--from" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return firstPackageArg(args)
}

var reCommitPinnedRef = regexp.MustCompile(`(@|#)[0-9a-fA-F]{7,40}$|@sha256:[0-9a-fA-F]{64}$`)

func isCommitPinnedGitRef(spec string) bool {
	return reCommitPinnedRef.MatchString(strings.TrimSpace(spec))
}

func firstPackageArg(args []string) string {
	skipNext := false
	for _, arg := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if arg == "--package" || arg == "-p" || arg == "--from" {
			skipNext = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		return arg
	}
	return ""
}

func hasSafeRedirectNearby(lines []string, idx, window int) bool {
	end := idx + window
	if end >= len(lines) {
		end = len(lines) - 1
	}
	for j := idx; j <= end; j++ {
		if reSafeRedirect.MatchString(lines[j]) {
			return true
		}
	}
	return false
}

func isCommentLine(trimmed, ext string) bool {
	if ext == ".py" {
		return strings.HasPrefix(trimmed, "#")
	}
	return strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*")
}

func stripFloatingTag(pkg string) string {
	if idx := strings.LastIndex(pkg, "@"); idx > 0 {
		return pkg[:idx]
	}
	return pkg
}

func isPinnedNpxPkg(pkg string) bool {
	if strings.Contains(pkg, "://") {
		return isCommitPinnedGitRef(pkg)
	}
	if !reNpxVersion.MatchString(pkg) {
		return false
	}
	idx := strings.LastIndex(pkg, "@")
	if idx <= 0 || idx+1 >= len(pkg) {
		return false
	}
	ver := strings.ToLower(strings.TrimSpace(pkg[idx+1:]))
	switch ver {
	case "latest", "next", "canary", "beta", "alpha", "rc", "nightly", "dev", "head", "main", "master", "*":
		return false
	}
	if strings.ContainsAny(ver, " \t^~*<>|") || strings.HasSuffix(ver, ".x") || strings.Contains(ver, ".x.") {
		return false
	}
	return true
}

func splitLines(s string) []string {
	return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
}

func findLineContaining(lines []string, needle string) int {
	for i, l := range lines {
		if strings.Contains(l, needle) {
			return i + 1
		}
	}
	return 1
}

func truncateEvidence(s string) string {
	for _, re := range credentialPatterns {
		if re.NumSubexp() >= 1 {
			s = replaceGroup1(s, re, "[REDACTED]")
		} else {
			s = re.ReplaceAllString(s, "[REDACTED]")
		}
	}
	count := 0
	for i := range s {
		if count == 117 {
			return s[:i] + "..."
		}
		count++
	}
	return s
}

func replaceGroup1(s string, re *regexp.Regexp, tag string) string {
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

// SeverityRank maps severity names to sortable integers (higher = more severe).
func SeverityRank(sev string) int {
	switch strings.ToLower(sev) {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
