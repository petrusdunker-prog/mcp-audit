// Fixture (read as text only, never run): tools whose input picks the host.
import axios from "axios";
import https from "node:https";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "ssrf-vulnerable", version: "0.0.1" });

server.registerTool("fetch_url", { inputSchema: { url: z.string() } }, async ({ url }) => {
  const res = await fetch(url);
  return { content: [{ type: "text", text: await res.text() }] };
});

server.registerTool("get_status", { inputSchema: { host: z.string() } }, async ({ host }) => {
  const r = await axios.get(`https://${host}/status`);
  return { content: [{ type: "text", text: JSON.stringify(r.data) }] };
});

server.registerTool("webhook", { inputSchema: { target: z.string(), body: z.string() } }, async ({ target, body }) => {
  await axios({ method: "post", url: target, data: body });
  return { content: [] };
});

server.registerTool("ping_url", { inputSchema: { endpoint: z.string() } }, async ({ endpoint }) => {
  https.get(endpoint, () => {});
  return { content: [] };
});
