// Fixture (read as text only, never run): host fixed or allowlisted.
import axios from "axios";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "ssrf-fixed", version: "0.0.1" });
const ALLOWED_HOSTS = ["api.github.com", "docs.example.org"];

// 1. Fixed host, input only in the path.
server.registerTool("get_repo", { inputSchema: { owner: z.string(), repo: z.string() } }, async ({ owner, repo }) => {
  const res = await fetch(`https://api.github.com/repos/${owner}/${repo}`);
  return { content: [{ type: "text", text: await res.text() }] };
});

// 2. Fixed base by concatenation.
server.registerTool("search", { inputSchema: { q: z.string() } }, async ({ q }) => {
  const r = await axios.get("https://docs.example.org/search?q=" + encodeURIComponent(q));
  return { content: [{ type: "text", text: String(r.data) }] };
});

// 3. Hostname allowlist on the parsed URL: still reported, but lowered.
server.registerTool("fetch_allowed", { inputSchema: { url: z.string() } }, async ({ url }) => {
  const u = new URL(url);
  if (u.protocol !== "https:" || !ALLOWED_HOSTS.includes(u.hostname)) throw new Error("host not allowed");
  const res = await fetch(url);
  return { content: [{ type: "text", text: await res.text() }] };
});
