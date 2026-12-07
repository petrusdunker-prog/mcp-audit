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

// Found on a real server: HOST = process.env.HOST || '::' in config.js,
// imported by the file that listens.
async function repoWithConfig(name, config, server) {
  const d = await repo(name, server);
  await writeFile(path.join(d, "config.ts"), config);
  return d;
}
const CHECKED = HEAD + "app.use(localhostOriginValidation());\n" + ROUTE;

test("net: a HOST setting that defaults to every interface is 'all', in the same file or imported", async () => {
  for (const [n, host] of [["v4", "0.0.0.0"], ["v6", "::"]]) {
    assert.deepEqual(ids(await checkAuth(await repo("default-" + n, CHECKED + `const HOST = process.env.HOST ?? "${host}";\napp.listen(3000, HOST);\n`))), ["high:net.all-interfaces"], n);
    const imported = await repoWithConfig("imported-" + n, `export const HOST = process.env.HOST || "${host}";\n`, 'import { HOST as H } from "./config.js";\n' + CHECKED + "app.listen(3000, H, () => {});\n");
    assert.deepEqual(ids(await checkAuth(imported)), ["high:net.all-interfaces"], n);
  }
  const ns = await repoWithConfig("imported-ns", 'export const HOST = "0.0.0.0";\n', 'import * as cfg from "./config.js";\n' + CHECKED + "app.listen(3000, cfg.HOST);\n");
  assert.deepEqual(ids(await checkAuth(ns)), ["high:net.all-interfaces"]);
  const obj = await repoWithConfig("imported-obj", 'export const config = { host: "0.0.0.0" };\n', 'import { config } from "./config.js";\n' + CHECKED + "app.listen({ port: 1, host: config.host });\n");
  assert.deepEqual(ids(await checkAuth(obj)), ["high:net.all-interfaces"]);
});

test("net: imported loopback default, reassigned or shadowed names are not 'every interface'", async () => {
  const loop = await repoWithConfig("imported-loop", 'export const HOST = process.env.HOST || "127.0.0.1";\n', 'import { HOST } from "./config.js";\n' + CHECKED + "app.listen(3000, HOST);\n");
  const letHost = await repo("let-host", CHECKED + 'let HOST = "0.0.0.0";\nHOST = "127.0.0.1";\napp.listen(3000, HOST);\n');
  const shadow = await repo("shadow-host", CHECKED + 'const HOST = "0.0.0.0";\nfunction start(HOST) { app.listen(3000, HOST); }\nstart("127.0.0.1");\n');
  for (const d of [loop, letHost, shadow]) assert.deepEqual(ids(await checkAuth(d)), [], d);
});

test("net: the same name bound in an unrelated function or block doesn't hide an open HOST", async () => {
  for (const [n, other] of [["param", "function h(HOST) { return HOST; }"], ["local", 'function f() { const HOST = "127.0.0.1"; return HOST; }'], ["block", '{ let HOST = "127.0.0.1"; void HOST; }']]) {
    assert.deepEqual(ids(await checkAuth(await repo("unrelated-" + n, CHECKED + 'const HOST = "0.0.0.0";\n' + other + "\napp.listen(3000, HOST);\n"))), ["high:net.all-interfaces"], n);
  }
  const inner = await repo("inner-local", CHECKED + 'const HOST = "0.0.0.0";\nfunction start() { if (x) { var HOST = pick(); } app.listen(3000, HOST); }\n');
  assert.deepEqual(ids(await checkAuth(inner)), []);
});

test("net: constants that import each other in a circle don't hang the scan", async () => {
  const d = await repoWithConfig("circle", 'import { B } from "./server.js";\nexport const A = B;\n', 'import { A } from "./config.js";\nexport const B = A;\n' + CHECKED + "app.listen(3000, A);\n");
  assert.deepEqual(ids(await checkAuth(d)), []);
});

test("net: an authenticated server open by default gets a note on the auth finding, not a new one", async () => {
  const fs = await checkAuth(await repo("authed-open", HEAD + AUTH + ROUTE + 'app.listen(3000, process.env.HOST || "::");\n'));
  assert.deepEqual(ids(fs), []);
  assert.match(fs.find((f) => f.id.startsWith("auth.http-auth-pattern-found")).detail, /every network interface by default/);
  const local = await checkAuth(await repo("authed-local", HEAD + AUTH + ROUTE + 'app.listen(3000, "127.0.0.1");\n'));
  assert.doesNotMatch(local.find((f) => f.id.startsWith("auth.http-auth-pattern-found")).detail, /every network interface/);
});
