import { readFile, writeFile } from "node:fs/promises";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { insideRoot, underRoot, tidyPath } from "./guard.js";

const server = new McpServer({ name: "notes", version: "1.0.0" });

server.registerTool("read_guarded", { inputSchema: { file: z.string() } }, async ({ file }) => {
  const safe = await insideRoot(file);
  return { content: [{ type: "text", text: await readFile(safe, "utf-8") }] };
});

server.registerTool("read_many_guarded", { inputSchema: { files: z.array(z.string()) } }, async ({ files }) => {
  const safe = await Promise.all(files.map((f) => insideRoot(f)));
  const texts = [];
  for (const s of safe) texts.push(await readFile(s, "utf-8"));
  return { content: [{ type: "text", text: texts.join("\n") }] };
});

server.registerTool("write_prefix_checked", { inputSchema: { file: z.string(), text: z.string() } }, async ({ file, text }) => {
  await writeFile(underRoot(file), text);
  return { content: [{ type: "text", text: "ok" }] };
});

server.registerTool("read_fake_guard", { inputSchema: { file: z.string() } }, async ({ file }) => {
  return { content: [{ type: "text", text: await readFile(tidyPath(file), "utf-8") }] };
});
