// Phase 10 step 2: in --url mode only a real 401/403 may be reported as
// "auth enforced". Everything else (server down, timeout, 404, 500, a
// non-MCP page) must say INCOMPLETE, never "good sign".
import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { auditLive } from "../dist/index.js";

const servers = [];
function fakeServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    servers.push(srv);
    srv.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${srv.address().port}/mcp`));
  });
}
after(() => { for (const s of servers) { s.closeAllConnections?.(); s.close(); } });

const status = (code) => (req, res) => { res.writeHead(code, { "content-type": "text/plain" }); res.end(`status ${code}`); };

async function live(url, timeoutMs = "1500") {
  process.env.MCP_AUDIT_LIVE_TIMEOUT_MS = timeoutMs;
  try {
    return await auditLive({ url });
  } finally {
    delete process.env.MCP_AUDIT_LIVE_TIMEOUT_MS;
  }
}

const ids = (r) => r.findings.map((f) => f.id);
const NEVER_GOOD = (r) => assert.ok(!ids(r).includes("live.http-auth-enforced"), `must not claim auth is enforced: ${ids(r)}`);

for (const code of [401, 403]) {
  test(`live: HTTP ${code} -> auth enforced (info)`, async () => {
    const r = await live(await fakeServer(status(code)));
    const f = r.findings.find((x) => x.id === "live.http-auth-enforced");
    assert.ok(f, `expected auth-enforced, got ${ids(r)}`);
    assert.equal(f.severity, "info");
    assert.match(f.detail, new RegExp(`HTTP ${code}`));
  });
}

for (const code of [404, 500]) {
  test(`live: HTTP ${code} -> INCOMPLETE, not a good sign`, async () => {
    const r = await live(await fakeServer(status(code)));
    NEVER_GOOD(r);
    const f = r.findings.find((x) => x.id === "live.http-unexpected-status");
    assert.ok(f, `expected unexpected-status, got ${ids(r)}`);
    assert.equal(f.severity, "medium");
  });
}

test("live: nothing listening -> connect-failed (medium), not a good sign", async () => {
  const r = await live("http://127.0.0.1:1/mcp");
  NEVER_GOOD(r);
  const f = r.findings.find((x) => x.id === "live.connect-failed");
  assert.ok(f);
  assert.equal(f.severity, "medium");
  assert.match(f.detail, /NOT a clean result/);
});

test("live: server that never answers -> times out, connect-failed", async () => {
  const url = await fakeServer(() => { /* hang */ });
  const started = Date.now();
  const r = await live(url, "400");
  assert.ok(Date.now() - started < 5000, "timeout should bound the wait");
  NEVER_GOOD(r);
  const f = r.findings.find((x) => x.id === "live.connect-failed");
  assert.ok(f);
  assert.match(f.detail, /within 400ms/);
});

test("live: a normal web page (200 text/html) -> not a good sign", async () => {
  const url = await fakeServer((req, res) => { res.writeHead(200, { "content-type": "text/html" }); res.end("<h1>hi</h1>"); });
  const r = await live(url);
  NEVER_GOOD(r);
  assert.ok(r.findings.some((f) => f.severity === "medium"), `expected an incomplete finding, got ${ids(r)}`);
});
