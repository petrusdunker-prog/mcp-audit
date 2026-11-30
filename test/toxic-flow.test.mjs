// Phase 13.5 step 2: toxic flows. One server whose tools can read untrusted
// content, reach private data and send data out.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { classifyTool, checkToxicFlows } from "../dist/checks/toxicFlowCheck.js";
import { checkToolFlows } from "../dist/checks/toolFlowCheck.js";
import { auditLive } from "../dist/index.js";

const FIX = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "test-fixtures", "live-toxic-flow", "server.ts");
const legs = (t) => [...classifyTool(typeof t === "string" ? { name: t } : t)].sort().join(",");

test("toxic flow: tools are classified by verb + object", () => {
  assert.equal(legs("list_issues"), "untrusted");
  assert.equal(legs("get_file_contents"), "private");
  assert.equal(legs("create_issue"), "outbound");
  assert.equal(legs("send_email"), "outbound");
  assert.equal(legs("write_file"), "");
  assert.equal(legs("get_status"), "");
  // Verb in the name can't pair with a noun from the description.
  assert.equal(legs({ name: "get_status", description: "Shows whether email is configured." }), "");
  // A free-form URL parameter makes fetch both a way in and a way out.
  assert.equal(legs({ name: "fetch", inputSchema: { properties: { url: { type: "string" } } } }), "outbound,untrusted");
});

test("toxic flow: all three legs in one server is flagged, two are not", () => {
  const f = checkToxicFlows(new Map([[".", [{ name: "get_issue" }, { name: "read_file" }, { name: "send_email" }]]]));
  assert.equal(f.length, 1);
  assert.match(f[0].detail, /get_issue.*read_file.*send_email/s);
  assert.deepEqual(checkToxicFlows(new Map([[".", [{ name: "read_file" }, { name: "send_email" }]]])), []);
});

test("toxic flow: live server is flagged; the --safe twin is not", async () => {
  const bad = await auditLive({ command: "npx", args: ["tsx", FIX] });
  assert.ok(bad.findings.some((f) => f.id === "toxicflow.trifecta"), bad.findings.map((f) => f.id).join(","));
  const good = await auditLive({ command: "npx", args: ["tsx", FIX, "--safe"] });
  assert.ok(!good.findings.some((f) => f.id.startsWith("toxicflow.")));
});

test("toxic flow: source scan groups by package, and code-proven legs count", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "mcp-audit-toxic-"));
  const tool = (name, body) => `server.registerTool("${name}", { description: "x" }, async ({ a }) => { ${body}; return { content: [] }; });\n`;
  try {
    // One server: fetch(url from input) proves untrusted + outbound, readFile proves private.
    await mkdir(path.join(dir, "one"));
    await writeFile(path.join(dir, "one", "package.json"), "{}");
    await writeFile(path.join(dir, "one", "server.ts"), 'import { readFileSync } from "node:fs";\n' + tool("grab", "await fetch(a)") + tool("peek", "readFileSync(a)"));
    // Two separate servers in a monorepo: each has only some legs.
    for (const [pkg, code] of [["fetcher", tool("grab", "await fetch(a)")], ["files", 'import { readFileSync } from "node:fs";\n' + tool("peek", "readFileSync(a)")]]) {
      await mkdir(path.join(dir, "mono", pkg), { recursive: true });
      await writeFile(path.join(dir, "mono", pkg, "package.json"), "{}");
      await writeFile(path.join(dir, "mono", pkg, "index.ts"), code);
    }
    const ids = (await checkToolFlows(dir)).filter((f) => f.id.startsWith("toxicflow.")).map((f) => f.id);
    assert.deepEqual(ids, ["toxicflow.trifecta.one"]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
