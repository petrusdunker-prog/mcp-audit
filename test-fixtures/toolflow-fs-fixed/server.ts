// Fixture (read as text only, never run): the same tools kept inside a
// folder. Nothing here may be critical/high.
import { readFile, realpath } from "node:fs/promises";
import fs from "node:fs";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "fs-fixed", version: "0.0.1" });
const ROOT = "/srv/notes";

async function validatePath(p: string): Promise<string> {
  const full = await realpath(path.resolve(ROOT, p));
  const rel = path.relative(ROOT, full);
  if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error("outside allowed folder");
  return full;
}

// 1. A validation helper: its result is safe.
server.registerTool("read_file", { inputSchema: { path: z.string() } }, async ({ path: p }) => {
  const safe = await validatePath(p);
  return { content: [{ type: "text", text: await readFile(safe, "utf8") }] };
});

// 2. basename strips any folder part.
server.registerTool("write_note", { inputSchema: { name: z.string(), body: z.string() } }, async ({ name, body }) => {
  fs.writeFileSync(path.join(ROOT, path.basename(name)), body);
  return { content: [] };
});

// 3. Inline containment check: still reported, but lowered.
server.registerTool("delete_note", { inputSchema: { file: z.string() } }, async ({ file }) => {
  const full = path.resolve(ROOT, file);
  if (!full.startsWith(ROOT + path.sep)) throw new Error("outside allowed folder");
  fs.unlinkSync(full);
  return { content: [] };
});

// 4. A fixed file; input only goes into the reply.
server.registerTool("read_config", { inputSchema: { label: z.string() } }, async ({ label }) => {
  const cfg = await readFile(path.join(ROOT, "config.json"), "utf8");
  return { content: [{ type: "text", text: `${label}: ${cfg}` }] };
});
