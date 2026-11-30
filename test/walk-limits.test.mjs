// Phase 10 step 3: the scanner must stay bounded on huge or hostile repos,
// and anything it skips must be reported, never silently treated as clean.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm, symlink } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { auditSource } from "../dist/index.js";

let root;
// Built at runtime so no real-shaped key is committed.
const fakeAws = "AKIA" + "Q3EGRTYH5VZKLMNP";

before(async () => {
  root = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-walk-"));
});
after(async () => { await rm(root, { recursive: true, force: true }); });

async function freshDir(name) {
  const d = path.join(root, name);
  await mkdir(d, { recursive: true });
  return d;
}

async function scan(dir, env = {}) {
  Object.assign(process.env, env);
  process.env.MCP_AUDIT_OSV_URL = "http://127.0.0.1:1/x"; // keep these tests offline
  process.env.MCP_AUDIT_OSV_TIMEOUT_MS = "200";
  try {
    return await auditSource(dir);
  } finally {
    for (const k of [...Object.keys(env), "MCP_AUDIT_OSV_URL", "MCP_AUDIT_OSV_TIMEOUT_MS"]) delete process.env[k];
  }
}

test("walk: over the file limit -> secret + auth scans report INCOMPLETE (medium)", async () => {
  const d = await freshDir("many");
  for (let i = 0; i < 12; i++) await writeFile(path.join(d, `f${String(i).padStart(2, "0")}.js`), "export {};\n");
  const r = await scan(d, { MCP_AUDIT_MAX_FILES: "5" });
  for (const id of ["secret.incomplete", "auth.incomplete"]) {
    const f = r.findings.find((x) => x.id === id);
    assert.ok(f, `expected ${id}`);
    assert.equal(f.severity, "medium");
    assert.match(f.detail, /NOT confirmed clean/);
  }
  assert.match(r.findings.find((x) => x.id === "secret.summary").title, /Scanned 5 file/);
});

test("walk: a file over the size limit is skipped and reported, not silently ignored", async () => {
  const d = await freshDir("big");
  await writeFile(path.join(d, "bundle.js"), `const k = "${fakeAws}";\n` + "x".repeat(5000));
  await writeFile(path.join(d, "small.js"), "export {};\n");
  const r = await scan(d, { MCP_AUDIT_MAX_FILE_BYTES: "1000" });
  const f = r.findings.find((x) => x.id === "secret.large-files-skipped");
  assert.ok(f, "expected large-files-skipped");
  assert.match(f.detail, /bundle\.js/);
  assert.ok(!r.findings.some((x) => x.id.startsWith("secret.known.")), "big file must not have been read");
});

test("walk: total-bytes cap stops the scan and says so", async () => {
  const d = await freshDir("bytes");
  for (let i = 0; i < 5; i++) await writeFile(path.join(d, `f${i}.js`), "y".repeat(400));
  const r = await scan(d, { MCP_AUDIT_MAX_TOTAL_BYTES: "1000" });
  const f = r.findings.find((x) => x.id === "secret.incomplete");
  assert.ok(f);
  assert.match(f.title, /MB total limit/);
});

test("walk: folders deeper than the depth limit are reported", async () => {
  const d = await freshDir("deep");
  await mkdir(path.join(d, "a", "b", "c", "d"), { recursive: true });
  await writeFile(path.join(d, "a", "b", "c", "d", "x.js"), "export {};\n");
  const r = await scan(d, { MCP_AUDIT_MAX_DEPTH: "2" });
  assert.ok(r.findings.some((x) => x.id === "secret.too-deep"));
});

test("walk: a symlink loop does not hang the scan", async (t) => {
  const d = await freshDir("loop");
  await writeFile(path.join(d, "a.js"), "export {};\n");
  try {
    await symlink(d, path.join(d, "self"), "junction");
  } catch {
    t.skip("cannot create symlinks/junctions here");
    return;
  }
  const started = Date.now();
  const r = await scan(d);
  assert.ok(Date.now() - started < 10000);
  assert.match(r.findings.find((x) => x.id === "secret.summary").title, /Scanned 1 file/);
});

test("walk: a normal small repo gets no limit findings", async () => {
  const d = await freshDir("normal");
  await writeFile(path.join(d, "index.js"), "export {};\n");
  const r = await scan(d);
  assert.ok(!r.findings.some((x) => /\.(incomplete|large-files-skipped|too-deep)$/.test(x.id) && !x.id.startsWith("deps.")));
});
