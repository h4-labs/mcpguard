import { createHash } from 'node:crypto';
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
  if (Array.isArray(v)) return '[' + v.map((item) => canonicalize(item)).join(',') + ']';
  const obj = v as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalize(obj[k])).join(',') + '}';
}

export function findHiddenUnicode(text: string): number | null {
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if (
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2060 && cp <= 0x2069) ||
      cp === 0xfeff ||
      (cp >= 0xe0000 && cp <= 0xe007f)
    ) {
      return cp;
    }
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
    for (const tool of tools) {
      const text = [tool.name, tool.description ?? '', tool.inputSchema ? JSON.stringify(tool.inputSchema) : ''].join('\n');
      const cp = findHiddenUnicode(text);
      if (cp !== null) {
        throw new McpViolationError('MCP_HIDDEN_UNICODE', `hidden Unicode U+${cp.toString(16).toUpperCase()}`, tool.name);
      }
      const digest = hashToolDef(tool);
      const prev = this.pins.get(tool.name);
      if (!prev) {
        this.pins.set(tool.name, digest);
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
  }
}

export function checkPath(rawPath: string, allowedRoots: string[]): void {
  if (!allowedRoots.length) return;
  if (!rawPath.trim() || rawPath.includes('\0')) {
    throw new McpViolationError('MCP_PATH_TRAVERSAL', 'empty or NUL-byte path argument');
  }
  const lower = rawPath.toLowerCase();
  if (lower.includes('%2e') || lower.includes('%2f') || lower.includes('%5c')) {
    throw new McpViolationError('MCP_PATH_TRAVERSAL', `encoded path delimiter rejected in "${rawPath}"`);
  }
  const normalized = rawPath.replace(/\\/g, path.sep);
  const absTarget = path.resolve(path.normalize(normalized));
  for (const root of allowedRoots) {
    const absRoot = path.resolve(path.normalize(root));
    const rel = path.relative(absRoot, absTarget);
    if (rel === '' || (rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel))) {
      return;
    }
  }
  throw new McpViolationError('MCP_PATH_TRAVERSAL', `path "${rawPath}" resolves outside allowed roots`);
}

const BLOCKED_METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  '169.254.169.254',
  '100.100.100.200',
  'fd00:ec2::254',
  'instance-data',
  'metadata.azure.internal',
]);

function isNonPublicIPv4(ip: string): boolean {
  const parts = ip.split('.').map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true;
  return false;
}

function unmapIPv4FromIPv6(host: string): string {
  if (!host.startsWith('::ffff:')) return '';
  const tail = host.slice(7);
  if (isIP(tail) === 4) return tail;
  const parts = tail.split(':');
  if (parts.length === 2 && /^[0-9a-f]{1,4}$/i.test(parts[0]) && /^[0-9a-f]{1,4}$/i.test(parts[1])) {
    const hi = parseInt(parts[0], 16);
    const lo = parseInt(parts[1], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return '';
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
  const host = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  if (!host) throw new McpViolationError('MCP_SSRF_BLOCKED', 'empty hostname');
  if (!opts.allowLocalhost && (host === 'localhost' || host.endsWith('.localhost'))) {
    throw new McpViolationError('MCP_SSRF_BLOCKED', `loopback host "${host}" blocked`);
  }
  if (BLOCKED_METADATA_HOSTS.has(host)) {
    throw new McpViolationError('MCP_SSRF_BLOCKED', `metadata host "${host}" blocked`);
  }
  const ipVer = isIP(host);
  if (ipVer === 4) {
    if (!(opts.allowLocalhost && host.startsWith('127.')) && isNonPublicIPv4(host)) {
      throw new McpViolationError('MCP_SSRF_BLOCKED', `non-public IPv4 ${host} blocked`);
    }
  } else if (ipVer === 6) {
    const mapped = unmapIPv4FromIPv6(host);
    if (
      host === '::' ||
      (!opts.allowLocalhost && (host === '::1' || mapped.startsWith('127.'))) ||
      host.startsWith('fe80:') ||
      host.startsWith('fc') ||
      host.startsWith('fd') ||
      (mapped && isNonPublicIPv4(mapped))
    ) {
      throw new McpViolationError('MCP_SSRF_BLOCKED', `non-public IPv6 ${host} blocked`);
    }
  }
}

export function checkShellArg(val: string): void {
  if (val.includes('\0') || /[;|&`><\n\r]/.test(val) || val.includes('$(') || val.includes('${')) {
    throw new McpViolationError('MCP_SHELL_METACHAR', 'disallowed shell metacharacter in argument');
  }
}

const SECRET_REGEXES = [
  /Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  /\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g,
];

const SENSITIVE_KEY_HINTS = ['token', 'secret', 'password', 'passwd', 'api_key', 'apikey', 'authorization', 'cookie', 'private_key'];

export function redactString(s: string): string {
  let out = s;
  for (const re of SECRET_REGEXES) out = out.replace(re, '[REDACTED]');
  return out;
}

export function redactRecord(obj: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
  if (!obj) return undefined;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    const low = k.toLowerCase();
    if (SENSITIVE_KEY_HINTS.some((h) => low.includes(h))) {
      out[k] = '[REDACTED]';
    } else if (typeof v === 'string') {
      out[k] = redactString(v);
    } else if (Array.isArray(v)) {
      out[k] = v.map((item) => (typeof item === 'string' ? redactString(item) : item));
    } else if (v && typeof v === 'object') {
      out[k] = redactRecord(v as Record<string, unknown>);
    } else {
      out[k] = v;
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
      actor_subject: subject,
      tool_name: tool,
      violation_code: isErr ? err.code : undefined,
      message: err instanceof Error ? redactString(err.message) : undefined,
      args_redacted: redactRecord(args),
    });
  }

  function inspectValue(toolName: string, key: string, val: unknown): void {
    if (typeof val === 'string') {
      if (cfg.allowedRoots?.length && PATH_HINTS.some((h) => key.includes(h))) {
        try { checkPath(val, cfg.allowedRoots); } catch (e) {
          if (e instanceof McpViolationError) throw new McpViolationError(e.code, e.message, toolName);
          throw e;
        }
      }
      if (URL_HINTS.some((h) => key.includes(h))) {
        try { checkUrl(val, cfg.ssrf); } catch (e) {
          if (e instanceof McpViolationError) throw new McpViolationError(e.code, e.message, toolName);
          throw e;
        }
      }
      const checkShell = cfg.shellArgTools ? cfg.shellArgTools.has(toolName) : SHELL_HINTS.some((h) => key.includes(h));
      if (checkShell) {
        try { checkShellArg(val); } catch (e) {
          if (e instanceof McpViolationError) throw new McpViolationError(e.code, e.message, toolName);
          throw e;
        }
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
