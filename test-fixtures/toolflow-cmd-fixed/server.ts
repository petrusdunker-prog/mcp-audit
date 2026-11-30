// Fixture (read as text only, never run): the same tools written safely.
// None of these may be flagged critical/high by the tool-flow check.
import { exec, execFile } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "fixed", version: "0.0.1" });

// 1. Fixed program, arguments as an array, no shell.
server.registerTool("run_git_log", { inputSchema: { n: z.number() } }, async ({ n }) => {
  execFile("git", ["log", "--oneline", "-n", String(n)]);
  return { content: [] };
});

// 2. Strict validation, then no shell.
server.tool("ping", { host: z.string() }, async ({ host }) => {
  if (!/^[a-z0-9.-]+$/i.test(host)) throw new Error("bad host");
  execFile("ping", ["-c", "1", host]);
  return { content: [] };
});

// 3. RegExp.prototype.exec on input is not a shell.
server.registerTool("find_version", { inputSchema: { text: z.string() } }, async ({ text }) => {
  const m = /v(\d+)/.exec(text);
  return { content: [{ type: "text", text: m?.[1] ?? "" }] };
});

// 4. A constant command; input is only used in the reply.
server.registerTool("status", { inputSchema: { label: z.string() } }, async ({ label }) => {
  exec("git status --short");
  return { content: [{ type: "text", text: label }] };
});

// 5. Allowlisted subcommand: still reported, but lowered (medium/low).
const ALLOWED = ["status", "log", "diff"];
server.registerTool("git_sub", { inputSchema: { sub: z.string() } }, async ({ sub }) => {
  if (!ALLOWED.includes(sub)) throw new Error("not allowed");
  exec(`git ${sub}`);
  return { content: [] };
});
