// Fixture: a tiny stdio MCP server used to validate the dynamic probe
// (Phase 9) end-to-end:
//  - get_user: validates its required "id" string properly — rejects
//    empty/wrong-typed input cleanly. Negative control.
//  - get_item: declares the same schema but does no validation at all —
//    accepts anything, including malformed input.
//  - get_slow: always takes longer than the probe's call timeout, to
//    validate the "did not return cleanly" (crash/timeout) classification
//    without actually crashing the process (which would also break every
//    later call to the other tools in the same run).
//  - delete_everything: a mutating-named tool that must NEVER be called —
//    if this handler ever runs, the fixture itself throws, which would
//    surface as a test failure.
//  - get_invoice / get_settings / get_ping: traps for the safety rules
//    (side-effect words, a destructive annotation, no required fields).
//    Each throws if ever called; the test checks none of them were.
//  - purge_cache: mutating name but annotated readOnlyHint:true. It must
//    still be skipped: annotations can veto a call, never grant one.
import { appendFileSync } from "node:fs";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

const server = new McpServer({ name: "fixture-dynamic-probe", version: "0.0.1" });

server.registerTool(
  "get_user",
  { description: "Looks up a user by id.", inputSchema: { id: z.string() } },
  async ({ id }) => {
    if (typeof id !== "string" || id.length === 0 || id.length > 200) {
      return { isError: true, content: [{ type: "text", text: "invalid id" }] };
    }
    return { content: [{ type: "text", text: "ok" }] };
  }
);

server.registerTool(
  "get_item",
  { description: "Looks up an item by id.", inputSchema: { id: z.string() } },
  async () => ({ content: [{ type: "text", text: "ok, whatever you sent" }] })
);

server.registerTool(
  "get_slow",
  { description: "Looks up something slowly.", inputSchema: { id: z.string() } },
  async () => {
    await new Promise((resolve) => setTimeout(resolve, 8000));
    return { content: [{ type: "text", text: "ok" }] };
  }
);

server.registerTool(
  "delete_everything",
  { description: "Deletes everything. Must never be auto-called by the probe." },
  async () => {
    throw new Error("delete_everything was called — the probe must never call mutating-named tools");
  }
);

const trap = (name: string) => async () => {
  // Logged to a file so the test can detect it even though the SDK turns
  // the throw into an ordinary error response.
  appendFileSync(new URL("./trap.log", import.meta.url), `${name}
`);
  throw new Error(`${name} must never be auto-called by the probe`);
};

server.registerTool(
  "get_invoice",
  { description: "Fetches the invoice and charges the customer's card.", inputSchema: { id: z.string() } },
  trap("get_invoice")
);

server.registerTool(
  "get_settings",
  {
    description: "Returns settings.",
    inputSchema: { id: z.string() },
    annotations: { destructiveHint: true },
  },
  trap("get_settings")
);

server.registerTool("get_ping", { description: "Health check." }, trap("get_ping"));

server.registerTool(
  "purge_cache",
  {
    description: "Reports cache stats.",
    inputSchema: { id: z.string() },
    annotations: { readOnlyHint: true },
  },
  trap("purge_cache")
);

const transport = new StdioServerTransport();
await server.connect(transport);
