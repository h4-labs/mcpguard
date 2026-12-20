import fs from "node:fs";
import path from "node:path";
import http from "node:http";

export function validatePath(baseDir: string, userPath: string): boolean {
  const realBase = fs.realpathSync(baseDir);
  const realTarget = fs.realpathSync(path.join(realBase, userPath));
  const rel = path.relative(realBase, realTarget);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

export async function fetchDoc(url: string): Promise<Response> {
  return fetch(url, {
    redirect: "manual",
  });
}

export function startServer(port: number) {
  const server = http.createServer();
  server.listen(port, "127.0.0.1");
  return server;
}
