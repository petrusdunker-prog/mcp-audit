// Phase 10 step 1: the dependency check must never report "no
// vulnerabilities" when it could not actually ask OSV.dev. Each test points
// the check at a fake local OSV that fails in a different way.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { auditSource } from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixture = path.join(__dirname, "..", "test-fixtures", "vulnerable-deps");

const servers = [];
function fakeOsv(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    servers.push(srv);
    srv.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${srv.address().port}/v1/query`));
  });
}
after(() => { for (const s of servers) { s.closeAllConnections?.(); s.close(); } });

async function scanWith(url, timeoutMs = "1500") {
  process.env.MCP_AUDIT_OSV_URL = url;
  process.env.MCP_AUDIT_OSV_TIMEOUT_MS = timeoutMs;
  try {
    return await auditSource(fixture);
  } finally {
    delete process.env.MCP_AUDIT_OSV_URL;
    delete process.env.MCP_AUDIT_OSV_TIMEOUT_MS;
  }
}

function assertIncomplete(report, reasonPattern) {
  const inc = report.findings.find((f) => f.id === "deps.incomplete");
  assert.ok(inc, "expected a deps.incomplete finding instead of a silent clean result");
  assert.equal(inc.severity, "medium");
  assert.match(inc.detail, reasonPattern);
  assert.match(inc.detail, /NOT confirmed safe/);
  const summary = report.findings.find((f) => f.id === "deps.summary");
  assert.match(summary.title, /^Checked 0 of \d+/);
}

test("deps: connection refused -> incomplete, not clean", async () => {
  // Port 1 on loopback: nothing listens there, so the connection is refused.
  assertIncomplete(await scanWith("http://127.0.0.1:1/v1/query"), /fetch failed|ECONNREFUSED|connect/i);
});

test("deps: OSV returns HTTP 500 -> incomplete, not clean", async () => {
  const url = await fakeOsv((req, res) => { res.writeHead(500); res.end("boom"); });
  assertIncomplete(await scanWith(url), /HTTP 500/);
});

test("deps: OSV hangs -> times out and reports incomplete", async () => {
  const url = await fakeOsv(() => { /* never respond */ });
  const started = Date.now();
  const report = await scanWith(url, "300");
  assert.ok(Date.now() - started < 5000, "timeout should bound the wait");
  assertIncomplete(report, /timed out/);
});

test("deps: malformed OSV body -> incomplete, not clean", async () => {
  const url = await fakeOsv((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ vulns: "not-an-array" }));
  });
  assertIncomplete(await scanWith(url), /malformed/);
});

test("deps: healthy fake OSV with no vulns -> clean, no incomplete finding", async () => {
  const url = await fakeOsv((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end("{}");
  });
  const report = await scanWith(url);
  assert.ok(!report.findings.some((f) => f.id === "deps.incomplete"));
  assert.ok(!report.findings.some((f) => f.id.startsWith("deps.vuln.")));
});
