// Fixture (read as text only, never run): tool input crosses into other
// files, handlers are wrapped, and tool names live in constants.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { handleTool } from "./dispatch.js";
import { archive } from "./tools/archive.js";

const server = new McpServer({ name: "crossfile", version: "0.0.1" });
const ARCHIVE_TOOL = "archive_folder";

function withLogging<T>(fn: T): T {
  return fn;
}

// Constant name + wrapped handler + imported helper.
server.registerTool(ARCHIVE_TOOL, { inputSchema: { folder: z.string() } }, withLogging(async ({ folder }) => {
  await archive(folder);
  return { content: [] };
}));

// Wrapped dispatcher that forwards request.params.arguments to another file.
server.server.setRequestHandler(
  CallToolRequestSchema,
  withLogging(async (request) => handleTool(request.params.name, request.params.arguments ?? {}))
);
