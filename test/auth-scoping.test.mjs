// Phase 10 step 5: auth is judged per HTTP endpoint file. Each case below
// is a real false all-clear or false alarm found while scanning public MCP
// repos with v0.1.0. Fixtures are written at runtime and only ever read.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { checkAuth } from "../dist/checks/authCheck.js";

let root;
before(async () => { root = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-auth-")); });
after(async () => { await rm(root, { recursive: true, force: true }); });

async function repo(name, files) {
  const d = path.join(root, name);
  for (const [rel, body] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(d, rel)), { recursive: true });
    await writeFile(path.join(d, rel), body);
  }
  return d;
}

const OPEN_SERVER = `
import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
app.post("/mcp", async (req, res) => { const t = new StreamableHTTPServerTransport(); await t.handleRequest(req, res); });
app.listen(3000);
`;
const verdicts = (fs) => fs.filter((f) => f.id.startsWith("auth.")).map((f) => `${f.severity}:${f.id}`);

test("auth: a comment mentioning authorization is NOT auth", async () => {
  const d = await repo("comment", { "server.ts": `// TODO: add authorization and an api key check\n/* bearer token later */\n${OPEN_SERVER}` });
  const v = verdicts(await checkAuth(d));
  assert.ok(v.includes("high:auth.http-no-auth-pattern"), v.join(", "));
});

test("auth: an OUTBOUND key (calling another API) is not inbound auth -> unclear (medium), not info", async () => {
  const d = await repo("outbound", {
    "server.ts": `${OPEN_SERVER}\nconst r = await fetch("https://api.github.com", { headers: { Authorization: \`Bearer \${process.env.GITHUB_API_KEY}\` } });\n`,
  });
  const v = verdicts(await checkAuth(d));
  assert.ok(v.includes("medium:auth.http-auth-unclear"), v.join(", "));
  assert.ok(!v.some((x) => x.startsWith("info:auth.http-auth-pattern-found")));
});

test("auth: real inbound check in an imported middleware file counts", async () => {
  const d = await repo("middleware", {
    "src/auth.ts": `export function requireKey(req, res, next) { if (req.headers["x-api-key"] !== process.env.KEY) return res.status(401).end(); next(); }\n`,
    "src/server.ts": `import { requireKey } from "./auth.js";\n${OPEN_SERVER.replace('app.post("/mcp", ', 'app.post("/mcp", requireKey, ')}`,
  });
  const v = verdicts(await checkAuth(d));
  assert.deepEqual(v, ["info:auth.http-auth-pattern-found"]);
});

test("auth: monorepo -> a protected server does not hide an unprotected sibling", async () => {
  const d = await repo("monorepo", {
    "packages/a/server.ts": `${OPEN_SERVER}\napp.use((req, res, next) => { if (!req.headers.authorization) return res.status(401).end(); next(); });\n`,
    "packages/b/server.ts": OPEN_SERVER,
  });
  const fs = await checkAuth(d);
  const high = fs.find((f) => f.severity === "high");
  assert.ok(high, verdicts(fs).join(", "));
  assert.equal(high.location.file, "packages/b/server.ts");
  assert.ok(fs.some((f) => f.severity === "info" && f.location?.file === "packages/a/server.ts"));
});

test("auth: an HTTP server that exists only in tests -> stdio-only, not an endpoint", async () => {
  const d = await repo("testonly", {
    "src/index.ts": `import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";\nconst t = new StdioServerTransport();\n`,
    "tests/testserver/index.ts": OPEN_SERVER,
    "src/server.test.ts": OPEN_SERVER,
  });
  assert.deepEqual(verdicts(await checkAuth(d)), ["info:auth.stdio-only"]);
});

test("auth: dev mock servers and scripts are not endpoints", async () => {
  const d = await repo("devonly", {
    "src/index.ts": `import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";\nnew StdioServerTransport();\n`,
    "dev/mock-api.ts": OPEN_SERVER,
    "scripts/smoke.mjs": OPEN_SERVER,
  });
  assert.deepEqual(verdicts(await checkAuth(d)), ["info:auth.stdio-only"]);
});

test("auth: a loopback bind in one file doesn't protect a second listener", async () => {
  const d = await repo("twolisteners", {
    "src/http-server.ts": `import { startMetrics } from "./metrics.js";\n${OPEN_SERVER.replace("app.listen(3000);", 'app.listen(3000, "127.0.0.1");')}`,
    "src/metrics.ts": `import express from "express";\nexport function startMetrics() { const app = express(); app.listen(9090); }\n`,
  });
  const fs = await checkAuth(d);
  assert.ok(fs.some((f) => f.severity === "medium" && f.id.startsWith("auth.http-network-restriction-only") && f.location.file === "src/http-server.ts"));
  assert.ok(fs.some((f) => f.severity === "high" && f.location.file === "src/metrics.ts"), verdicts(fs).join(", "));
});

test("auth: just mentioning a transport class name is not an endpoint", async () => {
  const d = await repo("mention", {
    "src/index.ts": `import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";\nnew StdioServerTransport();\n`,
    "src/exports.ts": `export { StreamableHTTPServerTransport, SSEServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";\n`,
  });
  assert.deepEqual(verdicts(await checkAuth(d)), ["info:auth.stdio-only"]);
});

test("auth: an MCP createServer() factory is not an HTTP server", async () => {
  const d = await repo("factory", {
    "src/index.ts": `import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";\nimport { createServer } from "./server.js";\nconst s = createServer();\nawait s.connect(new StdioServerTransport());\n`,
    "src/server.ts": `export const createServer = () => ({});\n`,
  });
  assert.deepEqual(verdicts(await checkAuth(d)), ["info:auth.stdio-only"]);
});
