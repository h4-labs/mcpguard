import { createHash } from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import { isIP } from 'node:net';
import path from 'node:path';

export interface ToolDef {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export interface SSRFOptions {
  allowHttp?: boolean;
  allowLocalhost?: boolean;
}

export interface AuditEvent {
  time: string;
  class_uid: number;
  category_uid: number;
  activity_name: string;
  severity_id: number;
  status: 'Success' | 'Blocked';
  actor_subject?: string;
  tool_name?: string;
  violation_code?: string;
  message?: string;
  args_redacted?: Record<string, unknown>;
}

export interface GuardConfig {
  allowedRoots?: string[];
  ssrf?: SSRFOptions;
  shellArgTools?: Set<string>;
  onAuditEvent?: (event: AuditEvent) => void;
}

export class McpViolationError extends Error {
  readonly code: string;
  readonly tool?: string;

  constructor(code: string, detail: string, tool?: string) {
    super(tool ? `${code} (${tool}): ${detail}` : `${code}: ${detail}`);
    this.name = 'McpViolationError';
    this.code = code;
    this.tool = tool;
  }
}

function canonicalize(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map((item) => (item === undefined ? 'null' : canonicalize(item))).join(',') + ']';
  const obj = v as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalize(obj[k])).join(',') + '}';
}

function rgiFlagEnd(text: string, start: number): number {
  const cps = Array.from(text.slice(start));
  if (!cps.length || cps[0].codePointAt(0) !== 0x1f3f4) return 0;
  let tagLen = 0;
  let offset = cps[0].length;
  for (let i = 1; i < cps.length; i++) {
    const cp = cps[i].codePointAt(0)!;
    offset += cps[i].length;
    if (cp === 0xe007f) {
      return tagLen >= 2 && tagLen <= 12 ? offset : 0;
    }
    if ((cp >= 0xe0061 && cp <= 0xe007a) || (cp >= 0xe0030 && cp <= 0xe0039)) {
      tagLen++;
      if (tagLen > 12) return 0;
      continue;
    }
    return 0;
  }
  return 0;
}

export function findHiddenUnicode(text: string): number | null {
  for (let i = 0; i < text.length; ) {
    const skip = rgiFlagEnd(text, i);
    if (skip > 0) {
      i += skip;
      continue;
    }
    const cp = text.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    if (
      cp === 0x00ad ||
      cp === 0x034f ||
      cp === 0x061c ||
      cp === 0x180e ||
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2060 && cp <= 0x2069) ||
      (cp >= 0xfe00 && cp <= 0xfe0f) ||
      cp === 0xfeff ||
      (cp >= 0xe0000 && cp <= 0xe007f) ||
      (cp >= 0xe0100 && cp <= 0xe01ef)
    ) {
      return cp;
    }
    i += step;
  }
  return null;
}

export function hashToolDef(tool: ToolDef): string {
  const payload = canonicalize({
    name: tool.name,
    description: tool.description ?? '',
    inputSchema: tool.inputSchema ?? null,
  });
  return createHash('sha256').update(payload).digest('hex');
}

export class ToolPinner {
  private readonly pins = new Map<string, string>();

  pinAll(tools: ToolDef[]): void {
    const pending = new Map<string, string>();
    for (const tool of tools) {
      const text = [tool.name, tool.description ?? '', tool.inputSchema ? JSON.stringify(tool.inputSchema) : ''].join('\n');
      const cp = findHiddenUnicode(text);
      if (cp !== null) {
        throw new McpViolationError('MCP_HIDDEN_UNICODE', `hidden Unicode U+${cp.toString(16).toUpperCase()}`, tool.name);
      }
      const digest = hashToolDef(tool);
      const prev = this.pins.get(tool.name);
      if (!prev) {
        const dup = pending.get(tool.name);
        if (dup && dup !== digest) {
          throw new McpViolationError(
            'MCP_SCHEMA_RUG_PULL',
            `duplicate tool "${tool.name}" definition mutated in snapshot (${dup.slice(0, 12)} -> ${digest.slice(0, 12)})`,
            tool.name
          );
        }
        pending.set(tool.name, digest);
        continue;
      }
      if (prev !== digest) {
        throw new McpViolationError(
          'MCP_SCHEMA_RUG_PULL',
          `tool "${tool.name}" mutated after pin (${prev.slice(0, 12)} -> ${digest.slice(0, 12)})`,
          tool.name
        );
      }
    }
    for (const [k, v] of pending) {
      this.pins.set(k, v);
    }
  }
}

function isWithinDir(root: string, target: string): boolean {
  const rel = path.relative(root, target);
  return rel === '' || (rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel));
}

function resolvePathNoPreClean(targetPath: string): string | null {
  const maxHops = 16;
  let cur = targetPath;
  for (let hop = 0; hop < maxHops; hop++) {
    try {
      return path.normalize(fs.realpathSync(cur));
    } catch {
      // Walk component-by-component without pre-collapsing link/.. sequences.
    }
    const parsed = path.parse(cur);
    const rootPrefix = parsed.root;
    const rest = cur.slice(rootPrefix.length);
    const parts = rest.split(path.sep);
    let rebuilt = rootPrefix;
    let redirected = false;
    for (let i = 0; i < parts.length; i++) {
      const seg = parts[i];
      if (!seg || seg === '.') continue;
      if (seg === '..') {
        rebuilt = path.dirname(rebuilt);
        continue;
      }
      const next = path.join(rebuilt, seg);
      try {
        const st = fs.lstatSync(next);
        if (st.isSymbolicLink()) {
          let linkDst = fs.readlinkSync(next);
          if (!path.isAbsolute(linkDst)) {
            linkDst = path.join(rebuilt, linkDst);
          }
          const rem = parts.slice(i + 1).filter(Boolean);
          cur = rem.length ? path.join(linkDst, ...rem) : linkDst;
          redirected = true;
          break;
        }
        rebuilt = fs.realpathSync(next);
        continue;
      } catch {
        // Non-existent segment; keep accumulating literal path.
      }
      rebuilt = next;
    }
    if (!redirected) {
      return path.normalize(rebuilt);
    }
  }
  return null;
}

export function checkPath(rawPath: string, allowedRoots: string[]): void {
  if (!allowedRoots.length) return;
  if (!rawPath.trim() || rawPath.includes('\0')) {
    throw new McpViolationError('MCP_PATH_TRAVERSAL', 'empty or NUL-byte path argument');
  }
  let decoded = rawPath;
  for (let i = 0; i < 16; i++) {
    let next = decoded;
    try {
      next = decodeURIComponent(decoded);
    } catch {
      break;
    }
    if (next === decoded) break;
    decoded = next;
  }
  for (const cand of [rawPath, decoded]) {
    const low = cand.toLowerCase();
    if (cand.includes('\0') || low.includes('%00') || low.includes('%2e') || low.includes('%2f') || low.includes('%5c')) {
      throw new McpViolationError('MCP_PATH_TRAVERSAL', `encoded path delimiter or NUL rejected in "${rawPath}"`);
    }
  }
  const normalized = decoded.replace(/\\/g, path.sep);
  const absTarget = path.isAbsolute(normalized) ? normalized : process.cwd() + path.sep + normalized;
  for (const root of allowedRoots) {
    const absRoot = path.resolve(path.normalize(root));
    let realRoot: string | null = null;
    try {
      realRoot = fs.realpathSync(absRoot);
    } catch {
      realRoot = null;
    }
    if (realRoot !== null) {
      const realTarget = resolvePathNoPreClean(absTarget);
      if (realTarget !== null && isWithinDir(realRoot, realTarget)) {
        return;
      }
      continue;
    }
    // Fallback for virtual roots that do not exist on disk.
    if (isWithinDir(absRoot, path.resolve(path.normalize(absTarget)))) {
      return;
    }
  }
  throw new McpViolationError('MCP_PATH_TRAVERSAL', `path "${rawPath}" resolves outside allowed roots`);
}

const BLOCKED_METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  '169.254.169.254',
  '169.254.170.2',
  '100.100.100.200',
  'fd00:ec2::254',
  'instance-data',
  'metadata.azure.internal',
]);

function isNonPublicIPv4(ip: string): boolean {
  const parts = ip.split('.').map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && c === 0) return true; // IETF Protocol Assignments
  if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true;
  return false;
}

function parseLegacyIPv4(host: string): string | null {
  const parts = host.split('.');
  if (parts.length < 1 || parts.length > 4) return null;
  const vals: number[] = [];
  for (const p of parts) {
    if (!p) return null;
    if (!/^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$/.test(p)) return null;
    let v: number;
    if (/^0[xX]/.test(p)) v = parseInt(p, 16);
    else if (p.length > 1 && p.startsWith('0')) v = parseInt(p, 8);
    else v = parseInt(p, 10);
    if (!Number.isFinite(v) || v < 0 || v > 0xffffffff) return null;
    vals.push(v);
  }
  let n: number;
  if (vals.length === 1) n = vals[0];
  else if (vals.length === 2) {
    if (vals[0] > 0xff || vals[1] > 0xffffff) return null;
    n = ((vals[0] << 24) >>> 0) + vals[1];
  } else if (vals.length === 3) {
    if (vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff) return null;
    n = ((vals[0] << 24) >>> 0) + (vals[1] << 16) + vals[2];
  } else {
    if (vals.some((v) => v > 0xff)) return null;
    n = ((vals[0] << 24) >>> 0) + (vals[1] << 16) + (vals[2] << 8) + vals[3];
  }
  return `${(n >>> 24) & 0xff}.${(n >>> 16) & 0xff}.${(n >>> 8) & 0xff}.${n & 0xff}`;
}

function expandIPv6Groups(ip: string): number[] | null {
  const halves = ip.toLowerCase().split('::');
  if (halves.length > 2) return null;
  const parsePart = (s: string): number[] | null => {
    if (!s) return [];
    const tokens = s.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes('.')) {
        if (i !== tokens.length - 1 || isIP(tok) !== 4) return null;
        const [a, b, c, d] = tok.split('.').map(Number);
        out.push((a << 8) | b, (c << 8) | d);
      } else if (/^[0-9a-f]{1,4}$/.test(tok)) {
        out.push(parseInt(tok, 16));
      } else {
        return null;
      }
    }
    return out;
  };
  const left = parsePart(halves[0]);
  if (!left) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const right = parsePart(halves[1]);
  if (!right || left.length + right.length >= 8) return null;
  const zeros = new Array<number>(8 - left.length - right.length).fill(0);
  return [...left, ...zeros, ...right];
}

function ipv4FromGroups(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

function isReservedIPv6Groups(g: number[]): boolean {
  if (g[0] === 0x2002) return true; // 2002::/16 (6to4)
  if (g[0] === 0x2001 && g[1] === 0x0000) return true; // 2001::/32 (Teredo)
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // 2001:db8::/32 (Documentation)
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) return true; // 64:ff9b::/96 (NAT64)
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0x0001) return true; // 64:ff9b:1::/48 (NAT64 local)
  if ((g[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 (site-local)
  if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 (link-local)
  if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 (unique local)
  if ((g[0] & 0xff00) === 0xff00) return true; // ff00::/8 (multicast)
  return false;
}

function embeddedIPv4FromGroups(g: number[]): string {
  const leadZero5 = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
  // IPv4-mapped IPv6: ::ffff:0:0/96 (including expanded 0:0:0:0:0:ffff:...)
  if (leadZero5 && g[5] === 0xffff) {
    return ipv4FromGroups(g[6], g[7]);
  }
  // IPv4-translated IPv6 (RFC 2765): ::ffff:0:0:0/96
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) {
    return ipv4FromGroups(g[6], g[7]);
  }
  // Deprecated IPv4-compatible IPv6: ::/96 (excluding :: and ::1)
  if (leadZero5 && g[5] === 0 && (g[6] !== 0 || g[7] > 1)) {
    return ipv4FromGroups(g[6], g[7]);
  }
  return '';
}

export function checkIP(rawIp: string, opts: SSRFOptions = {}): void {
  const ip = rawIp.replace(/^\[|\]$/g, '').toLowerCase();
  const ver = isIP(ip);
  if (ver === 4) {
    if (!(opts.allowLocalhost && ip.startsWith('127.')) && isNonPublicIPv4(ip)) {
      throw new McpViolationError('MCP_SSRF_BLOCKED', `non-public IPv4 ${ip} blocked`);
    }
    return;
  }
  if (ver === 6) {
    const g = expandIPv6Groups(ip);
    if (!g) {
      throw new McpViolationError('MCP_SSRF_BLOCKED', `invalid IPv6 address "${rawIp}"`);
    }
    const isUnspecified = g.every((x) => x === 0);
    const isLoopback = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 1;
    const mapped = embeddedIPv4FromGroups(g);
    const mappedBlocked = mapped !== '' && !(opts.allowLocalhost && mapped.startsWith('127.')) && isNonPublicIPv4(mapped);
    if (
      isUnspecified ||
      (!opts.allowLocalhost && isLoopback) ||
      isReservedIPv6Groups(g) ||
      mappedBlocked
    ) {
      throw new McpViolationError('MCP_SSRF_BLOCKED', `non-public IPv6 ${ip} blocked`);
    }
    return;
  }
  throw new McpViolationError('MCP_SSRF_BLOCKED', `invalid IP address "${rawIp}"`);
}

export function checkUrl(rawUrl: string, opts: SSRFOptions = {}): void {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new McpViolationError('MCP_SSRF_BLOCKED', `invalid URL "${rawUrl}"`);
  }
  const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
  if (scheme !== 'https' && !(opts.allowHttp && scheme === 'http')) {
    throw new McpViolationError('MCP_SSRF_BLOCKED', `disallowed URL scheme "${scheme}"`);
  }
  const trimmed = rawUrl.trim();
  const authority = trimmed.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '').split(/[/?#]/, 1)[0];
  if (parsed.username || parsed.password || authority.includes('@')) {
    throw new McpViolationError('MCP_SSRF_BLOCKED', `userinfo embedded in URL "${rawUrl}" blocked`);
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  if (!host) throw new McpViolationError('MCP_SSRF_BLOCKED', 'empty hostname');
  if (!opts.allowLocalhost && (host === 'localhost' || host.endsWith('.localhost'))) {
    throw new McpViolationError('MCP_SSRF_BLOCKED', `loopback host "${host}" blocked`);
  }
  if (BLOCKED_METADATA_HOSTS.has(host)) {
    throw new McpViolationError('MCP_SSRF_BLOCKED', `metadata host "${host}" blocked`);
  }
  if (isIP(host) !== 0) {
    checkIP(host, opts);
    return;
  }
  const legacy = parseLegacyIPv4(host);
  if (legacy) {
    checkIP(legacy, opts);
  }
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_SAFE_REDIRECTS = 5;
const SENSITIVE_REDIRECT_HEADERS = ['authorization', 'cookie', 'proxy-authorization'];

export async function safeFetch(
  inputUrl: string,
  init: RequestInit = {},
  opts: SSRFOptions = {},
  fetchImpl: typeof fetch = globalThis.fetch
): Promise<Response> {
  let current = inputUrl;
  let initialOrigin: string | null = null;
  let headers = new Headers(init.headers);
  let method = init.method;
  let body = init.body;

  for (let hop = 0; hop <= MAX_SAFE_REDIRECTS; hop++) {
    checkUrl(current, opts);
    const parsed = new URL(current.trim());
    if (initialOrigin === null) initialOrigin = parsed.origin;
    const host = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
    if (isIP(host) === 0) {
      const records = await dns.lookup(host, { all: true });
      if (!records.length) {
        throw new McpViolationError('MCP_SSRF_BLOCKED', `host "${host}" resolved to no addresses`);
      }
      for (const rec of records) {
        checkIP(rec.address, opts);
      }
    }

    const resp = await fetchImpl(parsed.href, {
      ...init,
      method,
      body,
      headers,
      redirect: 'manual',
    });
    const loc = resp.headers.get('location');
    if (!REDIRECT_STATUSES.has(resp.status) || !loc) {
      return resp;
    }
    await resp.body?.cancel?.().catch(() => {});
    if (hop === MAX_SAFE_REDIRECTS) {
      throw new McpViolationError('MCP_SSRF_BLOCKED', `exceeded maximum redirects (${MAX_SAFE_REDIRECTS})`);
    }
    const nextUrl = new URL(loc, parsed.href);
    checkUrl(nextUrl.href, opts);
    if (nextUrl.origin !== initialOrigin) {
      const nextHeaders = new Headers(headers);
      for (const h of SENSITIVE_REDIRECT_HEADERS) nextHeaders.delete(h);
      headers = nextHeaders;
    }
    if (resp.status === 303 && method && method.toUpperCase() !== 'GET' && method.toUpperCase() !== 'HEAD') {
      method = 'GET';
      body = undefined;
    }
    current = nextUrl.href;
  }
  throw new McpViolationError('MCP_SSRF_BLOCKED', 'redirect loop');
}

export function checkShellArg(val: string): void {
  if (val.includes('\0') || /[;|&`><\n\r]/.test(val) || val.includes('$(') || val.includes('${')) {
    throw new McpViolationError('MCP_SHELL_METACHAR', 'disallowed shell metacharacter in argument');
  }
}

const SECRET_REGEXES = [
  /(?<=:\/\/)[^/@\s]+:[^/@\s]+(?=@)/g,
  /(?<=^|[^A-Za-z0-9])(?:Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*/gi,
  /(?<=^|[^A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  /(?<=^|[^A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{12,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|gh[oprsu]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|(?:AK|AS)IA[0-9A-Z]{16}|xox[abeprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|(?:gsk_|hf_|npm_)[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{16,})/g,
];

const SENSITIVE_KEY_HINTS = ['token', 'secret', 'password', 'passwd', 'api_key', 'api-key', 'apikey', 'x-api-key', 'authorization', 'cookie', 'private_key', 'private-key'];

export function redactString(s: string): string {
  let out = s;
  for (const re of SECRET_REGEXES) out = out.replace(re, '[REDACTED]');
  return out;
}

function redactAny(v: unknown): unknown {
  if (typeof v === 'string') return redactString(v);
  if (Array.isArray(v)) return v.map((item) => redactAny(item));
  if (v && typeof v === 'object') return redactRecord(v as Record<string, unknown>);
  return v;
}

export function redactRecord(obj: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
  if (!obj) return undefined;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    const low = k.toLowerCase();
    if (SENSITIVE_KEY_HINTS.some((h) => low.includes(h))) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = redactAny(v);
    }
  }
  return out;
}

const PATH_HINTS = ['path', 'file', 'dir', 'root', 'target', 'dest', 'src'];
const URL_HINTS = ['url', 'uri', 'endpoint', 'href', 'webhook', 'callback'];
const SHELL_HINTS = ['cmd', 'command', 'shell', 'arg', 'script', 'exec'];

export function createMcpGuard(cfg: GuardConfig = {}) {
  const pinner = new ToolPinner();

  function emit(activity: string, subject: string | undefined, tool: string | undefined, args: Record<string, unknown> | undefined, err?: unknown) {
    if (!cfg.onAuditEvent) return;
    const isErr = err instanceof McpViolationError;
    cfg.onAuditEvent({
      time: new Date().toISOString(),
      class_uid: 6003,
      category_uid: 6,
      activity_name: activity,
      severity_id: err ? 4 : 1,
      status: err ? 'Blocked' : 'Success',
      actor_subject: subject ? redactString(subject) : undefined,
      tool_name: tool ? redactString(tool) : undefined,
      violation_code: isErr ? err.code : undefined,
      message: err instanceof Error ? redactString(err.message) : undefined,
      args_redacted: redactRecord(args),
    });
  }

  function rewrapViolation(e: unknown, toolName: string): never {
    if (e instanceof McpViolationError) {
      if (e.tool) throw e;
      const prefix = `${e.code}: `;
      const detail = e.message.startsWith(prefix) ? e.message.slice(prefix.length) : e.message;
      throw new McpViolationError(e.code, detail, toolName);
    }
    throw e;
  }

  function inspectValue(toolName: string, key: string, val: unknown): void {
    if (typeof val === 'string') {
      if (cfg.allowedRoots?.length && PATH_HINTS.some((h) => key.includes(h))) {
        try { checkPath(val, cfg.allowedRoots); } catch (e) { rewrapViolation(e, toolName); }
      }
      if (URL_HINTS.some((h) => key.includes(h))) {
        try { checkUrl(val, cfg.ssrf); } catch (e) { rewrapViolation(e, toolName); }
      }
      const checkShell = cfg.shellArgTools ? cfg.shellArgTools.has(toolName) : SHELL_HINTS.some((h) => key.includes(h));
      if (checkShell) {
        try { checkShellArg(val); } catch (e) { rewrapViolation(e, toolName); }
      }
      return;
    }
    if (Array.isArray(val)) {
      for (const item of val) inspectValue(toolName, key, item);
      return;
    }
    if (val && typeof val === 'object') {
      for (const [k, inner] of Object.entries(val as Record<string, unknown>)) {
        inspectValue(toolName, k.toLowerCase(), inner);
      }
    }
  }

  return {
    checkToolsList(tools: ToolDef[], subject?: string): void {
      try {
        pinner.pinAll(tools);
        emit('tools/list', subject, undefined, undefined);
      } catch (err) {
        emit('tools/list', subject, undefined, undefined, err);
        throw err;
      }
    },
    checkToolCall(toolName: string, args: Record<string, unknown>, subject?: string): void {
      try {
        inspectValue(toolName, '', args);
        emit('tools/call', subject, toolName, args);
      } catch (err) {
        emit('tools/call', subject, toolName, args, err);
        throw err;
      }
    },
  };
}
