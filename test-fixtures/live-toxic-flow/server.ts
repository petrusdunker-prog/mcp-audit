// Fixture: a stdio MCP server whose tools together form a toxic flow:
// one reads content strangers write (issues), one reads private files, one
// sends email. With --safe the email tool is left out (negative control).
// Tools never do anything real.
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

const safe = process.argv.includes("--safe");
const server = new McpServer({ name: "fixture-toxic-flow", version: "0.0.1" });
const ok = async () => ({ content: [{ type: "text" as const, text: "ok" }] });

server.registerTool("get_issue", { description: "Get an issue from the tracker.", inputSchema: { id: z.number() } }, ok);
server.registerTool("read_file", { description: "Read a file from the project.", inputSchema: { path: z.string() } }, ok);
if (!safe) server.registerTool("send_email", { description: "Send an email.", inputSchema: { to: z.string(), body: z.string() } }, ok);

await server.connect(new StdioServerTransport());
