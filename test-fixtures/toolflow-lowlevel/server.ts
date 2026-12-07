// Fixture (read as text only, never run): low-level Server API shapes where
// tool input is pulled out of request.params by destructuring, or handed to
// a dispatch table.
import { execSync, exec } from "node:child_process";
import { readFileSync } from "node:fs";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const server = new Server({ name: "lowlevel", version: "0.0.1" }, { capabilities: { tools: {} } });
const other = new Server({ name: "lowlevel-2", version: "0.0.1" }, { capabilities: { tools: {} } });
const third = new Server({ name: "lowlevel-3", version: "0.0.1" }, { capabilities: { tools: {} } });

// 1. `arguments` renamed while destructuring request.params, then a cast.
server.setRequestHandler(CallToolRequestSchema, async (req) => {
  const { name, arguments: toolArgs } = req.params;
  if (name === "grep_repo") {
    const { term, dir } = toolArgs as { term: string; dir: string };
    const out = execSync("grep -rn " + term + " " + dir).toString();
    return { content: [{ type: "text", text: out }] };
  }
  // The tool NAME is not tool input: this must stay clean.
  console.error(execSync(`logger called ${name}`).toString());
  return { content: [] };
});

// 2. Two steps: pull params out of the request, then arguments out of params.
other.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { params } = request;
  const { arguments: a } = params;
  const listing = readFileSync(String(a?.file), "utf8");
  return { content: [{ type: "text", text: listing }] };
});

// 3. A dispatch table: the dispatcher hands the arguments to whichever entry.
const toolTable = {
  deploy_env: async ({ env }: { env: string }) => {
    exec(`./scripts/deploy.sh ${env}`);
    return "started";
  },
  async uptime() {
    return execSync("uptime").toString();
  },
};
third.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
  const fn = (toolTable as Record<string, (a: unknown) => Promise<string>>)[params.name];
  const text = await toolTable[params.name as keyof typeof toolTable](params.arguments as never);
  return { content: [{ type: "text", text: text ?? String(fn) }] };
});
