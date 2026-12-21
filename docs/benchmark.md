# `mcpguard` Static Scanner Verification & Corpus Coverage (`v0.4.0`)

Reproducible offline test suite verifying rule precision and zero credential leakage across MCP JSON configurations and TypeScript/Go/Python source fixtures.

## Reproduce

```bash
go test -race -v -count=1 ./audit/...
go run ./cmd/mcpguard audit audit/testdata/vuln
go run ./cmd/mcpguard audit audit/testdata/clean
cd ts && node --test test/guard.test.mjs
```

## Measured Coverage Matrix

| Fixture / Suite | Expected | Observed | Rules Covered | Raw Secret Leaked |
|---|---:|---:|---|---|
| `audit/testdata/vuln` (`mcp.json`, `server.ts`) | 7 | 7 | `MCPG-001`..`MCPG-006` | NO (`[REDACTED]`) |
| `audit/testdata/clean` | 0 | 0 | All (0 false positives) | NO |
| `TestScanMCPConfigV040VectorsAndClean` — OpenCode `mcp` array command + arg secret | 2 | 2 | `MCPG-003`, `MCPG-004` | NO (`[REDACTED]`) |
| `TestScanMCPConfigV040VectorsAndClean` — Claude Code `projects.<path>.mcpServers` + URL query secret | 2 | 2 | `MCPG-003`, `MCPG-004` | NO (`[REDACTED]`) |
| `TestScanMCPConfigV040VectorsAndClean` — Pinned array command + `${VAR}` refs | 0 | 0 | All (0 false positives) | NO |
| TypeScript runtime middleware (`ts/test/guard.test.mjs`) | 6/6 pass | 6/6 pass | Schema pin, traversal, symlink, SSRF, `safeFetch`, OCSF redaction | NO |

## Notes

- Static checks are deterministic offline pattern and JSON parsers; they do not execute target MCP servers or replace inter-procedural taint analysis.
- Credential values matched by `MCPG-004` are replaced with `[REDACTED]` before JSON/SARIF/text emission.
