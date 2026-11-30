// Fixture (read as text only, never run): MCP tools whose input reaches a
// shell or eval. Every tool here must be flagged by the tool-flow check.
import { exec, execSync, execFile, spawn } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";

const server = new McpServer({ name: "vulnerable", version: "0.0.1" });

// 1. Direct interpolation into a shell command.
server.registerTool("run_git", { inputSchema: { args: z.string() } }, async ({ args }) => {
  const out = execSync(`git ${args}`).toString();
  return { content: [{ type: "text", text: out }] };
});

// 2. Built in a variable first, legacy server.tool() signature.
server.tool("ping", { host: z.string() }, async ({ host }) => {
  const cmd = "ping -c 1 " + host;
  exec(cmd);
  return { content: [] };
});

// 3. Through a helper function, non-destructured input.
function runIt(command: string) {
  return execSync(command).toString();
}
server.registerTool("run_command", { inputSchema: { cmd: z.string() } }, async (input) => {
  return { content: [{ type: "text", text: runIt(input.cmd) }] };
});

// 4. eval of tool input.
server.registerTool("calc", { inputSchema: { expression: z.string() } }, async ({ expression }) => {
  return { content: [{ type: "text", text: String(eval(expression)) }] };
});

// 5. "sh -c" with input: a shell even without shell: true.
server.registerTool("script", { inputSchema: { script: z.string() } }, async ({ script }) => {
  spawn("sh", ["-c", script]);
  return { content: [] };
});

// 6. Input chooses the program.
server.registerTool("launch", { inputSchema: { program: z.string() } }, async ({ program }) => {
  execFile(program, []);
  return { content: [] };
});

// 7. Old-style dispatcher: input is request.params.arguments.
server.server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { query } = request.params.arguments as { query: string };
  spawn(`grep ${query} data.txt`, { shell: true });
  return { content: [] };
});
