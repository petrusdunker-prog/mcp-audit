// Phase 12 step 4: HTTP MCP servers reachable from the network or from
// websites (all interfaces, DNS rebinding, CORS *). Fixtures written at
// runtime and only ever read.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { checkAuth } from "../dist/checks/authCheck.js";

let root;
before(async () => { root = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-net-")); });
after(async () => { await rm(root, { recursive: true, force: true }); });
async function repo(name, body) {
  const d = path.join(root, name);
  await mkdir(d, { recursive: true });
  await writeFile(path.join(d, "server.ts"), body);
  return d;
}
const HEAD = 'import express from "express";\nimport cors from "cors";\nimport { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";\nconst app = express();\n';
const ROUTE = 'app.post("/mcp", async (req, res) => { const t = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined }); await t.handleRequest(req, res); });\n';
const AUTH = 'app.use((req, res, next) => { if (req.headers.authorization !== `Bearer ${process.env.KEY}`) return res.status(401).end(); next(); });\n';
const ids = (fs) => fs.filter((f) => f.id.startsWith("net.")).map((f) => `${f.severity}:${f.id}`).sort();

test("net: listen(port) with no auth -> the no-auth finding also says 'every network interface' (no duplicate HIGH)", async () => {
  const fs = await checkAuth(await repo("open", HEAD + ROUTE + "app.listen(3000);\n"));
  assert.deepEqual(ids(fs), []);
  const noAuth = fs.find((f) => f.id === "auth.http-no-auth-pattern");
  assert.match(noAuth.detail, /every network interface/);
});

test("net: Origin-checked but listening on every interface -> its own HIGH", async () => {
  const fs = await checkAuth(await repo("origin-all", HEAD + 'app.use(localhostOriginValidation());\n' + ROUTE + 'app.listen(3000, "0.0.0.0");\n'));
  assert.deepEqual(ids(fs), ["high:net.all-interfaces"]);
});

test("net: loopback MCP endpoint without Host/Origin check -> DNS rebinding (medium)", async () => {
  const fs = await checkAuth(await repo("rebind", HEAD + ROUTE + 'app.listen(3000, "127.0.0.1");\n'));
  assert.deepEqual(ids(fs), ["medium:net.dns-rebinding"]);
});

test("net: loopback with the SDK's rebinding protection -> nothing", async () => {
  const body = HEAD + ROUTE.replace("{ sessionIdGenerator: undefined }", '{ sessionIdGenerator: undefined, enableDnsRebindingProtection: true, allowedHosts: ["127.0.0.1"] }') + 'app.listen(3000, "127.0.0.1");\n';
  assert.deepEqual(ids(await checkAuth(await repo("rebind-ok", body))), []);
});

test("net: a comment mentioning allowedHosts is not protection", async () => {
  const fs = await checkAuth(await repo("rebind-comment", HEAD + "// TODO: allowedHosts\n" + ROUTE + 'app.listen(3000, "127.0.0.1");\n'));
  assert.deepEqual(ids(fs), ["medium:net.dns-rebinding"]);
});

test("net: cors() with no auth -> any-origin (medium); a specific origin list is fine", async () => {
  const any = await checkAuth(await repo("cors-any", HEAD + "app.use(cors());\n" + ROUTE + 'app.listen(3000, "127.0.0.1");\n'));
  assert.ok(ids(any).includes("medium:net.cors-any-origin"));
  const list = await checkAuth(await repo("cors-list", HEAD + 'app.use(cors({ origin: ["https://app.example.net"] }));\n' + ROUTE + 'app.listen(3000, "127.0.0.1");\n'));
  assert.ok(!ids(list).includes("medium:net.cors-any-origin"));
});

test("net: an authenticated server is not flagged for bind or CORS", async () => {
  const fs = await checkAuth(await repo("authed", HEAD + AUTH + "app.use(cors());\n" + ROUTE + "app.listen(3000);\n"));
  assert.deepEqual(ids(fs), []);
});

test("net: a host from config (HOST env with a loopback default) is not 'every interface'", async () => {
  const fs = await checkAuth(await repo("envhost", HEAD + 'app.use(localhostOriginValidation());\n' + ROUTE + 'app.listen(3000, process.env.HOST || "127.0.0.1");\n'));
  assert.ok(!ids(fs).some((x) => x.includes("all-interfaces")));
});

test("net: a listen(port) wrapper around listen(port, '127.0.0.1') is loopback, not every interface", async () => {
  const body = HEAD + ROUTE + 'const server = app;\nconst wrapper = { listen: (p) => server.listen(p, "127.0.0.1") };\nwrapper.listen(3000);\n';
  assert.ok(!ids(await checkAuth(await repo("wrapper", body))).some((x) => x.includes("all-interfaces")));
});

test("net: CORS * behind an Origin check (like the SDK's localhostOriginValidation) is not flagged", async () => {
  const fs = await checkAuth(await repo("cors-origin", HEAD + "app.use(localhostOriginValidation());\napp.use(cors({ origin: true }));\n" + ROUTE + 'app.listen(3000, "127.0.0.1");\n'));
  assert.ok(!ids(fs).includes("medium:net.cors-any-origin"));
});
