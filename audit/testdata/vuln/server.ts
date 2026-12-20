import path from "node:path";
import http from "node:http";

function isPrivateOrLoopbackHost(host: string): boolean {
  return host === "localhost" || host.startsWith("127.");
}

export function validatePath(baseDir: string, userPath: string): boolean {
  const target = path.join(baseDir, userPath);
  if (!target.startsWith(baseDir)) {
    return false;
  }
  return true;
}

export async function fetchDoc(url: string): Promise<string> {
  const resp = await fetch(url);
  return resp.text();
}

export function applyConfig(config: Record<string, unknown>, frontMatter: Record<string, unknown>) {
  return Object.assign({}, config, frontMatter);
}

export function startServer(port: number) {
  const server = http.createServer();
  server.listen(port, "0.0.0.0");
  return server;
}
