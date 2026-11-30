// Phase 11 step 3: plain-text keys in MCP client/project config files.
// Fixtures are written at runtime with fake values and only ever read.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { auditMcpConfigFile, checkMcpConfigs } from "../dist/checks/mcpConfigCheck.js";
import { auditSource } from "../dist/index.js";

const FAKE = "zq8eR7tY" + "6uI5oP4aWx"; // random-looking, not a real provider format
let root;
before(async () => { root = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-cfg-")); });
after(async () => { await rm(root, { recursive: true, force: true }); });

async function file(rel, body) {
  const f = path.join(root, rel);
  await mkdir(path.dirname(f), { recursive: true });
  await writeFile(f, typeof body === "string" ? body : JSON.stringify(body, null, 2));
  return f;
}
const wheres = (fs) => fs.filter((f) => f.id.startsWith("mcpconfig.literal-credential.")).map((f) => f.title.split(", ").pop());

test("mcp-config: literal env token, header, flag and URL param are all flagged high and masked", async () => {
  const f = await file("a/.mcp.json", {
    mcpServers: {
      github: { command: "npx", args: ["-y", "server-github", "--api-key", FAKE], env: { GITHUB_PERSONAL_ACCESS_TOKEN: FAKE } },
      remote: { url: `https://server.example.net/mcp?api_key=${FAKE}`, headers: { Authorization: `Bearer ${FAKE}` } },
    },
  });
  const fs = await auditMcpConfigFile(f, ".mcp.json");
  assert.deepEqual(wheres(fs).sort(), ["URL parameter api_key", "argument --api-key", "env GITHUB_PERSONAL_ACCESS_TOKEN", "header Authorization"].sort());
  for (const x of fs) {
    assert.equal(x.severity, "high");
    assert.ok(!x.detail.includes(FAKE), "value must be masked");
  }
});

test("mcp-config: references and placeholders are NOT flagged", async () => {
  const f = await file("b/.mcp.json", {
    mcpServers: {
      a: { command: "x", env: { GITHUB_TOKEN: "${GITHUB_TOKEN}", API_KEY: "$API_KEY", SECRET: "your-secret-here", NODE_ENV: "production-mode" } },
      b: { url: "https://x.net/mcp", headers: { Authorization: "Bearer ${input:token}" } },
    },
  });
  assert.deepEqual(wheres(await auditMcpConfigFile(f, ".mcp.json")), []);
});

test("mcp-config: VS Code JSONC (comments, trailing commas, 'servers' key) is parsed", async () => {
  const f = await file("c/.vscode/mcp.json", `{\n  // my servers\n  "servers": {\n    "db": { "command": "x", "env": { "DB_PASSWORD": "${FAKE}", }, },\n  },\n}\n`);
  assert.deepEqual(wheres(await auditMcpConfigFile(f, ".vscode/mcp.json")), ["env DB_PASSWORD"]);
});

test("mcp-config: Claude Code's nested per-project mcpServers are found", async () => {
  const f = await file("d/.claude.json", { projects: { "/some/path": { mcpServers: { s: { command: "x", env: { SERVICE_TOKEN: FAKE } } } } } });
  assert.deepEqual(wheres(await auditMcpConfigFile(f, "~/.claude.json")), ["env SERVICE_TOKEN"]);
});

test("mcp-config: Codex TOML env tables and inline env are read", async () => {
  const f = await file("e/.codex/config.toml", `model = "x"\n\n[mcp_servers.one]\ncommand = "npx"\nenv = { ONE_API_KEY = "${FAKE}" }\n\n[mcp_servers.two.env]\nTWO_SECRET = "${FAKE}"\nSAFE = "\${HOME}"\n`);
  assert.deepEqual(wheres(await auditMcpConfigFile(f, "~/.codex/config.toml")).sort(), ["env ONE_API_KEY", "env TWO_SECRET"]);
});

test("mcp-config: scan picks up project MCP configs but ignores unrelated settings.json", async () => {
  const repo = path.join(root, "repo");
  await file("repo/.cursor/mcp.json", { mcpServers: { s: { command: "x", env: { MY_TOKEN: FAKE } } } });
  await file("repo/settings.json", { mcpServers: { s: { command: "x", env: { OTHER_TOKEN: FAKE } } } });
  const fs = await checkMcpConfigs(repo);
  assert.deepEqual(fs.map((f) => f.location.file), [".cursor/mcp.json"]);
  const report = await auditSource(repo);
  assert.ok(report.findings.some((f) => f.id.startsWith("mcpconfig.literal-credential.")));
  assert.ok(!JSON.stringify(report).includes(FAKE), "full scan output must not contain the value");
});

test("mcp-config: an unparseable config says it was NOT checked", async () => {
  const f = await file("f/.mcp.json", "{ this is not json");
  const fs = await auditMcpConfigFile(f, ".mcp.json");
  assert.equal(fs[0].id, "mcpconfig.unparseable..mcp.json");
  assert.match(fs[0].detail, /NOT checked/);
});
