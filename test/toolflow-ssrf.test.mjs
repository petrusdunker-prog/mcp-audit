// Phase 12 step 3: tool input choosing the host of an outgoing request.
import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkToolFlows } from "../dist/checks/toolFlowCheck.js";

const fx = (n) => path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "test-fixtures", n);
const flows = (fs) => fs.filter((f) => f.id.startsWith("toolflow.ssrf."));
const tool = (f) => f.title.match(/Tool "([^"]+)"/)[1];

test("toolflow/ssrf: fetch, axios (call + object form) and https.get with an input host are flagged", async () => {
  const fs = flows(await checkToolFlows(fx("toolflow-ssrf-vulnerable")));
  assert.deepEqual(fs.map(tool).sort(), ["fetch_url", "get_status", "ping_url", "webhook"]);
  for (const f of fs) assert.equal(f.severity, "high");
  assert.match(fs[0].detail, /169\.254\.169\.254/);
});

test("toolflow/ssrf: a fixed host is fine; a hostname allowlist on the parsed URL lowers it", async () => {
  const fs = flows(await checkToolFlows(fx("toolflow-ssrf-fixed")));
  assert.deepEqual(fs.map(tool), ["fetch_allowed"]);
  assert.equal(fs[0].confidence, "low");
  assert.equal(fs[0].severity, "medium");
});

test("toolflow/ssrf: a base URL from code (template, concatenation, via a variable) fixes the host", async () => {
  const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
  const os = await import("node:os");
  const dir = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-base-"));
  try {
    await writeFile(path.join(dir, "server.ts"), [
      'const BASE_URL = "https://api.vendor.net/v1";',
      'server.registerTool("a", {}, async ({ endpoint }) => { const url = `${BASE_URL}${endpoint}`; await fetch(url); return { content: [] }; });',
      'server.registerTool("b", {}, async ({ id }) => { await fetch(BASE_URL + "/items/" + id); return { content: [] }; });',
      'server.registerTool("c", {}, async ({ path: p }) => { await fetch(new URL(p, BASE_URL)); return { content: [] }; });',
      'server.registerTool("d", {}, async ({ base, p }) => { await fetch(`${base}/x/${p}`); return { content: [] }; });',
    ].join("\n"));
    const fs = flows(await checkToolFlows(dir));
    assert.deepEqual(fs.map(tool), ["d"], "only the tool whose base itself is input is SSRF");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("toolflow: many same-kind findings collapse into one listing the tools", async () => {
  const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
  const os = await import("node:os");
  const dir = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-group-"));
  try {
    const lines = ['import { readFile } from "node:fs/promises";'];
    for (let i = 0; i < 8; i++) lines.push(`server.registerTool("parse_${i}", {}, async ({ file }) => ({ content: [{ type: "text", text: String(await readFile(file)) }] }));`);
    await writeFile(path.join(dir, "server.ts"), lines.join("\n"));
    const fs = (await checkToolFlows(dir)).filter((f) => f.id.startsWith("toolflow.path-traversal."));
    assert.equal(fs.length, 1);
    assert.match(fs[0].title, /^8 tools read files at a path from their input \(8 places\)$/);
    assert.match(fs[0].detail, /parse_0, parse_1/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
