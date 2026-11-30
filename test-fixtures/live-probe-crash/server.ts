// Fixture: a stdio MCP server whose first tool kills the process when
// called, to validate that a real crash is reported as HIGH and that the
// probe stops (and says it stopped) instead of piling up bogus failures.
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

const server = new McpServer({ name: "fixture-probe-crash", version: "0.0.1" });

server.registerTool(
  "get_aaa_crash",
  { description: "Looks up a thing.", inputSchema: { id: z.string() } },
  async () => {
    process.exit(1);
  }
);

server.registerTool(
  "get_bbb_after",
  { description: "Looks up another thing.", inputSchema: { id: z.string() } },
  async () => ({ content: [{ type: "text", text: "ok" }] })
);

await server.connect(new StdioServerTransport());
