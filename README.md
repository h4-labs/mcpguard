# mcpguard

Zero-dependency runtime security middleware for Model Context Protocol (MCP) servers in **Go** (`github.com/h4-labs/mcpguard`) and **TypeScript/Node.js** (`@h4-labs/mcp-guard`).

Official MCP SDKs handle OAuth 2.1 / RFC 9728 token verification, but leave four runtime layers to each server author:
1. Detecting mid-session tool schema mutations (`tools/list` rug-pulls) and hidden Unicode bidi/tag instructions.
2. Enforcing canonical filesystem root containment (including symlink and dangling-parent escapes) on `tools/call` arguments.
3. Blocking SSRF across DNS resolution and HTTP redirects toward loopback, RFC 1918 ranges, CGNAT, cloud metadata endpoints, and IPv4-mapped IPv6 addresses.
4. Catching shell metacharacters and emitting OCSF 1.3 JSON audit events with automatic token/secret redaction.

## Go Quickstart (3 lines with `go-sdk`)

```go
guard := mcpguard.New(mcpguard.Config{
    AllowedRoots: []string{"/srv/workspace"},
    AuditWriter:  os.Stderr,
})

// Inside server.AddReceivingMiddleware(...) before executing tools/call:
if err := guard.CheckToolCall(ctx, actorSub, params.Name, argsMap); err != nil {
    return nil, err
}

// Redirect-safe, DNS-rebinding-resistant HTTP client:
client := mcpguard.SafeHTTPClient(mcpguard.SSRFOptions{})
```

Pinning tool snapshots across `tools/list`:

```go
if err := guard.CheckToolsList(actorSub, toolDefs); err != nil {
    return nil, err
}
```

## TypeScript Quickstart (`@h4-labs/mcp-guard`)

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

## What It Checks

- **Schema Pinning (`ToolPinner`):** Canonical SHA-256 digest over tool `name`, `description`, and `inputSchema`; rejects mutations after first sight and scans for `U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+2069`, mid-string `U+FEFF`, and Unicode tag characters (`U+E0000..U+E007F`).
- **Canonical Path Containment (`CheckPath` / `checkPath`):** Rejects NUL bytes, encoded `%2e`/`%2f`/`%5c` delimiters, backslash escapes, symlink escapes, and non-existent write targets beneath symlinked parents outside `AllowedRoots` (resolving both root and target via `filepath.EvalSymlinks` / `fs.realpathSync` whenever the root exists on disk).
- **SSRF & Redirect Guard (`CheckURL`, `CheckIP`, `SafeHTTPClient` / `checkUrl`, `checkIP`, `safeFetch`):** Enforces HTTPS by default, rejects trailing-dot/localhost loopbacks, RFC 1918, link-local (`169.254.169.254`), `metadata.google.internal`, `100.64.0.0/10` CGNAT, and `::ffff:` IPv4-mapped IPv6 bypasses. `SafeHTTPClient` resolves DNS and dials the validated IP directly while re-checking every redirect hop (max 5) and stripping `Authorization`, `Cookie`, and `Proxy-Authorization` across origins. `safeFetch` validates DNS and every redirect hop with `redirect: 'manual'` and strips the same credentials cross-origin.
- **Shell Guard (`CheckShellArg` / `checkShellArg`):** Rejects `; | & \` > < \n \r $( ${ \0` on command/shell keys or explicit tool allowlists.
- **OCSF 1.3 Audit Emitter:** Emits single-line JSON events (`class_uid: 6003`) while redacting Bearer JWTs, `ghp_`, `github_pat_`, `sk-`, `AKIA`, `xox*`, and sensitive parameter keys (`token`, `secret`, `password`, `api_key`).

## Limitations

- `CheckURL` / `checkUrl` inspect literal URLs/IPs synchronously without DNS resolution; use `SafeHTTPClient` / `safeFetch` for outbound requests.
- In Node.js, `safeFetch` resolves DNS prior to delegating to `fetchImpl` (unlike Go's `SafeHTTPClient`, which pins the dialed socket IP directly).
- Shell metacharacter filtering is defense-in-depth and does not replace parameterized `exec.Command` / `execFile` without a shell.

## Verification

```bash
go vet ./... && go test -race -v ./...
node --test ts/test/guard.test.mjs
```
