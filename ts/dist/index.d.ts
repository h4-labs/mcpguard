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
export declare class McpViolationError extends Error {
  readonly code: string;
  readonly tool?: string;
  constructor(code: string, detail: string, tool?: string);
}
export declare function findHiddenUnicode(text: string): number | null;
export declare function hashToolDef(tool: ToolDef): string;
export declare class ToolPinner {
  pinAll(tools: ToolDef[]): void;
}
export declare function checkPath(rawPath: string, allowedRoots: string[]): void;
export declare function checkIP(rawIp: string, opts?: SSRFOptions): void;
export declare function checkUrl(rawUrl: string, opts?: SSRFOptions): void;
export declare function safeFetch(
  inputUrl: string,
  init?: RequestInit,
  opts?: SSRFOptions,
  fetchImpl?: typeof fetch
): Promise<Response>;
export declare function checkShellArg(val: string): void;
export declare function redactString(s: string): string;
export declare function redactRecord(obj: Record<string, unknown> | undefined): Record<string, unknown> | undefined;
export declare function createMcpGuard(cfg?: GuardConfig): {
  checkToolsList(tools: ToolDef[], subject?: string): void;
  checkToolCall(toolName: string, args: Record<string, unknown>, subject?: string): void;
};
