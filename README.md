# mcpguard

[![CI](https://github.com/h4-labs/mcpguard/actions/workflows/ci.yml/badge.svg)](https://github.com/h4-labs/mcpguard/actions/workflows/ci.yml)

Zero-dependency security scanner (CLI + SARIF 2.1.0 + GitHub Action) and runtime middleware (Go + TypeScript) for Model Context Protocol (MCP) servers and client configurations.

`mcpguard` targets the gaps left outside OAuth token verification:
1. Static detection of unpinned `npx`/`uvx` servers, hardcoded credentials in MCP JSON/TOML configs (including Codex CLI `config.toml`, Zed `context_servers`, and Windsurf/Gemini URL aliases), emoji-safe hidden Unicode smuggling with tag-plane decoding (`MCPG-007`), dangerous schemes/cloud IMDS/alternate-IP SSRF endpoints (`MCPG-008`), symlink/prefix path bypasses, unchecked `fetch()` redirects, wildcard binds, and unfiltered front-matter merges.
2. Runtime enforcement in Go and TypeScript for tool schema pinning (rug-pulls and hidden Unicode), canonical filesystem containment, DNS-validated SSRF/redirect blocking, shell metacharacter filtering, and redacted OCSF 1.3 audit logs.

## Install CLI

```bash
# Homebrew (macOS / Linux)
brew tap h4-labs/tap
brew install mcpguard

# Scoop (Windows)
scoop bucket add h4-labs https://github.com/h4-labs/scoop-bucket
scoop install h4-labs/mcpguard

# Go
go install github.com/h4-labs/mcpguard/cmd/mcpguard@v0.6.0
```

Requires Go 1.23+. No external Go module dependencies.

## CLI Usage

Scan a repository or directory:

```bash
mcpguard audit .
```

Auto-discover and scan local MCP client configs (`claude_desktop_config.json`, `~/.claude.json`, `~/.codex/config.toml`, `~/.gemini/settings.json`, `~/.config/zed/settings.json`, `~/.cursor/mcp.json`, `~/.codeium/windsurf/mcp_config.json`, `~/.config/opencode/opencode.json`, `~/.kiro/settings/mcp.json`, `~/.trae/mcp.json`, `~/.aws/amazonq/mcp.json`, `.vscode/mcp.json`, `.mcp.json`):

```bash
mcpguard audit --discover
```

Export SARIF 2.1.0 for GitHub Code Scanning or JSON for automation:

```bash
mcpguard audit --format sarif --out mcpguard.sarif .
mcpguard audit --format json --fail-on medium .
```

Exit codes: `0` clean or below `--fail-on`, `1` findings at or above `--fail-on`, `2` usage or I/O error.

### Sample Output

Captured from `mcpguard audit --fail-on none ./audit/testdata/vuln` (example output format; rule output unchanged from `v0.3.0`):

```text
mcpguard v0.3.0: 7 finding(s) across 2 scanned file(s)

[HIGH] MCPG-003 (CWE-78) audit/testdata/vuln/mcp.json:5
  MCP server "demo-files" runs unpinned npx package "@example/mcp-files"
  evidence: command=npx pkg=@example/mcp-files
[HIGH] MCPG-004 (CWE-798) audit/testdata/vuln/mcp.json:7
  MCP server "demo-files" embeds a hardcoded credential in env.API_KEY
  evidence: env.API_KEY=[REDACTED]
[HIGH] MCPG-002 (CWE-918) audit/testdata/vuln/server.ts:4
  isPrivateOrLoopbackHost appears to check literals only with no DNS resolution or pinned dispatcher in this file
  evidence: function isPrivateOrLoopbackHost(host: string): boolean {
[HIGH] MCPG-001 (CWE-59) audit/testdata/vuln/server.ts:10
  Prefix check startsWith(baseDir) lacks a trailing path separator and allows sibling-directory traversal
  evidence: if (!target.startsWith(baseDir)) {
[HIGH] MCPG-002 (CWE-918) audit/testdata/vuln/server.ts:17
  Outbound fetch() omits explicit redirect: "manual" or "error" handling
  evidence: const resp = await fetch(url);
[HIGH] MCPG-006 (CWE-94) audit/testdata/vuln/server.ts:22
  Untrusted front-matter object merged directly into runtime configuration without an allowlist
  evidence: return Object.assign({}, config, frontMatter);
[MEDIUM] MCPG-005 (CWE-668) audit/testdata/vuln/server.ts:27
  Server binds to wildcard address (0.0.0.0 or ::) rather than loopback
  evidence: server.listen(port, "0.0.0.0");
```

Running on the hardened fixtures (`mcpguard audit ./audit/testdata/clean`):

```text
mcpguard v0.3.0: 0 findings across 2 scanned file(s)
```

## Audit Rules

| Rule ID | Severity | CWE | Scope | What It Detects |
|---|---|---|---|---|
| `MCPG-001` | high | `CWE-59` | JS/TS/Go/Py | `startsWith(baseDir)` without trailing path separator; logical `\|\|` short-circuiting `realpath` ancestry checks |
| `MCPG-002` | high | `CWE-918` | JS/TS | `fetch()` without explicit `redirect: "manual"`/`"error"`; literal-only `isPrivateOrLoopbackHost` without DNS lookup/pinning |
| `MCPG-003` | high | `CWE-78` | JSON/Source | Unpinned `npx`/`uvx` MCP server packages (including floating tags like `@latest`, `@next`, `@canary`, `*`); `shell: true`; `--no-sandbox` |
| `MCPG-004` | high | `CWE-798` | JSON configs | Hardcoded API tokens (`sk-`, `[sr]k_(live\|test)_`, `gh[oprsu]_`, `github_pat_`, `glpat-`, `xox*`, `AKIA`/`ASIA`, `AIza`, `gsk_`, `hf_`, `npm_`, `pypi-`, `SG.`, `Bearer eyJ...`) in `env`/`headers`/`url`/`args` (always redacted) |
| `MCPG-005` | medium | `CWE-668` | JS/TS/Go/Py | Wildcard binds (`0.0.0.0`, `::`) or HTTP `listen(port)` omitting an explicit loopback host |
| `MCPG-006` | high | `CWE-94` | JS/TS | Unfiltered `Object.assign` or spread merging untrusted front-matter into runtime configuration |
| `MCPG-007` | high | `CWE-116` | JSON/TOML/MD | Emoji-safe hidden Unicode smuggling (bidi, zero-width, and Unicode Tag-plane decoding) |
| `MCPG-008` | high | `CWE-918` | JSON/TOML | Dangerous URL schemes, cloud IMDS endpoints (`169.254.169.254`, `169.254.170.2`), and alternate-IP SSRF targets |

## GitHub Actions (Code Scanning)

```yaml
- uses: actions/checkout@v4
- uses: h4-labs/mcpguard@v0.6.0
  with:
    path: "."
    format: sarif
    output: mcpguard.sarif
    fail-on: high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: mcpguard.sarif
```

## Runtime Middleware

### Go (`github.com/h4-labs/mcpguard`)

```go
guard := mcpguard.New(mcpguard.Config{
    AllowedRoots: []string{"/srv/workspace"},
    AuditWriter:  os.Stderr,
})

// Pin tool definitions across tools/list:
if err := guard.CheckToolsList(actorSub, toolDefs); err != nil {
    return nil, err
}

// Guard tools/call arguments before execution:
if err := guard.CheckToolCall(ctx, actorSub, params.Name, argsMap); err != nil {
    return nil, err
}

// Redirect-safe, DNS-rebinding-resistant HTTP client:
client := mcpguard.SafeHTTPClient(mcpguard.SSRFOptions{})
```

### TypeScript (`@h4-labs/mcp-guard`)

```ts
import { createMcpGuard, safeFetch } from '@h4-labs/mcp-guard';

const guard = createMcpGuard({
  allowedRoots: ['/srv/workspace'],
  onAuditEvent: (ev) => console.error(JSON.stringify(ev)),
});

guard.checkToolsList(tools, actorSubject);
guard.checkToolCall(toolName, args, actorSubject);

const resp = await safeFetch('https://api.example.com/data');
```

## Limitations

- The `audit` subcommand performs offline line- and JSON-level static checks; it does not execute target code or replace full inter-procedural AST/taint analysis.
- `MCPG-002` checks `redirect: "manual"`/`"error"` within an 8-line window after `fetch(` and checks for DNS pinning keywords in the same file, so cross-file helpers may require manual review.
- `CheckURL` / `checkUrl` inspect literal URLs/IPs synchronously without DNS resolution; use `SafeHTTPClient` / `safeFetch` for outbound requests.
- In Node.js, `safeFetch` resolves DNS prior to delegating to `fetchImpl` (whereas Go's `SafeHTTPClient` pins the dialed socket IP directly).
- Shell metacharacter filtering is defense-in-depth and does not replace parameterized execution without a shell.

## Verification

```bash
go vet ./... && go test -race -v ./...
go build ./cmd/mcpguard
cd ts && npm test && npm pack --dry-run
```

See [docs/benchmark.md](docs/benchmark.md) for the measured corpus matrix covering `audit/testdata`, OpenCode `mcp` array commands, Claude Code project-scoped `mcpServers`, and URL/arg credential redaction.

## License

MIT — see [LICENSE](LICENSE).
