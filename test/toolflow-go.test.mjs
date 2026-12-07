// Go MCP tools (mark3labs/mcp-go and the official go-sdk): tool input
// followed to a shell, file paths and outbound requests. Read as text only.
import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkToolFlows } from "../dist/checks/toolFlowCheck.js";

const fx = (n) => path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "test-fixtures", "go-flows", n);
const flows = (fs) => fs.filter((f) => /^toolflow\.(command-injection|path-traversal|ssrf)\./.test(f.id));
const tool = (f) => f.title.match(/Tool "([^"]+)"/)?.[1];

test("go flows: both SDKs, helpers and inline handlers are followed, with Go fix advice", async () => {
  const fs = flows(await checkToolFlows(fx("vulnerable")));
  const byTool = Object.fromEntries(fs.map((f) => [tool(f), f]));
  assert.deepEqual(Object.keys(byTool).sort(), ["cleanDir", "ping_host", "probe_url", "read_config"], fs.map((f) => f.title).join(" | "));
  assert.match(byTool.ping_host.title, /exec\.Command\("bash", "-c", \.\.\.\)/);
  assert.match(byTool.ping_host.detail, /through the helper runShell\(\)/);
  assert.match(byTool.ping_host.detail, /never "sh", "-c" with input/, "Go advice");
  assert.equal(byTool.cleanDir.severity, "critical", "go-sdk typed args reaching os.RemoveAll");
  assert.match(byTool.read_config.title, /reads files .*os\.ReadFile/);
  assert.match(byTool.probe_url.title, /fetches a URL whose host comes from its input \(http\.Get/);
});

test("go flows: the fixed versions raise nothing critical/high", async () => {
  const fs = flows(await checkToolFlows(fx("fixed")));
  assert.deepEqual(fs.filter((f) => f.severity === "critical" || f.severity === "high").map((f) => f.title), []);
  for (const f of fs) assert.equal(f.confidence, "low", f.title);
});

test("go flows: tool descriptions from mcp.WithDescription are checked too", async () => {
  const all = await checkToolFlows(fx("vulnerable"));
  assert.match(all.find((f) => f.id === "toolflow.summary").title, /1 Go file/);
});
