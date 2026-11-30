// Fixture (read as text only, never run): file tools with no folder limit.
import { readFile } from "node:fs/promises";
import fs from "node:fs";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "fs-vulnerable", version: "0.0.1" });
const NOTES_DIR = "/srv/notes";

server.registerTool("read_file", { inputSchema: { path: z.string() } }, async ({ path: p }) => {
  return { content: [{ type: "text", text: await readFile(p, "utf8") }] };
});

server.registerTool("write_note", { inputSchema: { name: z.string(), body: z.string() } }, async ({ name, body }) => {
  fs.writeFileSync(path.join(NOTES_DIR, name), body);
  return { content: [] };
});

server.registerTool("delete_note", { inputSchema: { file: z.string() } }, async ({ file }) => {
  await fs.promises.unlink(`${NOTES_DIR}/${file}`);
  return { content: [] };
});

function listFolder(dir: string) {
  return fs.readdirSync(dir);
}
server.registerTool("list_dir", { inputSchema: { dir: z.string() } }, async ({ dir }) => {
  return { content: [{ type: "text", text: listFolder(dir).join("\n") }] };
});

server.registerTool("move_note", { inputSchema: { to: z.string() } }, async ({ to }) => {
  fs.renameSync(path.join(NOTES_DIR, "draft.md"), to);
  return { content: [] };
});
