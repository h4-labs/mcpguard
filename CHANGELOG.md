# Changelog

All notable changes to `mcpguard` are documented here.

## [0.6.0] - 2026-12-27

### Added
- Pure-Go OpenAI Codex CLI `config.toml` (`[mcp_servers.<name>]`) parser and Zed `context_servers` (including nested `command: {path, args, env}`) + Windsurf/Gemini CLI URL/header aliases (`serverUrl`, `httpUrl`, `endpoint`, `http_headers`).
- Extended `audit --discover` with `~/.codex/config.toml`, `~/.gemini/settings.json`, and Zed `settings.json` paths on Linux, macOS, and Windows.
- `MCPG-007` (`CWE-116`): emoji-safe hidden Unicode smuggling detection (skipping RGI subdivision flags, ZWJ `U+200D`, and VS-16 `U+FE0F`) with secret-scrubbed Unicode Tag Plane ASCII decoding.
- `MCPG-008` (`CWE-918`): dangerous URL schemes (`file://`, `gopher://`, `dict://`, etc.), cloud IMDS hosts/IPs (including `169.254.170.2`), and alternate-encoded non-public IPs in MCP configs without false positives on canonical localhost dev servers.
- Added `169.254.170.2` (AWS ECS task metadata) and RGI subdivision flag skipping to Go and TypeScript runtime guards.

## [0.5.0] - 2026-12-25

### Fixed
- Quoted and env-bound all composite action inputs in `action.yml` (fixing unquoted `${{ inputs.path }}`).
- Expanded Go/TypeScript SSRF and traversal parity (`198.18.0.0/15`, `TEST-NET-1/2/3`, `2002::/16`, `2001::/32`, NAT64, `fec0::/10`, userinfo, legacy IPv4, fixed-point percent-decoding).

## [0.4.2] - 2026-12-22
- Previous tagged release.
