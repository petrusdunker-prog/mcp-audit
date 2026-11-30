// Phase 10 step 6: typos in CI config must fail loudly, never turn into a
// silently green build, and SARIF must point at real lines with real rules.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, writeFile, rm, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { toSarif } from "../dist/sarif.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname, "..");
const CLI = path.join(ROOT, "dist", "cli.js");
const fixture = (name) => path.join(ROOT, "test-fixtures", name);
const OFFLINE = { ...process.env, MCP_AUDIT_OSV_URL: "http://127.0.0.1:1/x", MCP_AUDIT_OSV_TIMEOUT_MS: "100" };

function run(args) {
  try {
    const stdout = execFileSync("node", [CLI, ...args], { encoding: "utf-8", cwd: ROOT, env: OFFLINE, stdio: "pipe" });
    return { stdout, stderr: "", status: 0 };
  } catch (err) {
    return { stdout: err.stdout ?? "", stderr: err.stderr ?? "", status: err.status };
  }
}

test("cli: a misspelled --fail-on is an error, not a gate that never fails", () => {
  const r = run(["scan", fixture("http-no-auth"), "--fail-on", "hight"]);
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /Allowed choices are critical, high, medium, low, info/);
});

test("cli: an unknown --format is an error, not silent text output", () => {
  const r = run(["scan", fixture("stdio-only"), "--format", "xml"]);
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /Allowed choices are text, json, sarif/);
});

test("cli: scanning a path that doesn't exist fails with exit 2", () => {
  const r = run(["scan", path.join(ROOT, "no-such-folder-xyz")]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /does not exist\. Nothing was scanned/);
});

test("cli: scanning a file instead of a folder fails with exit 2", () => {
  const r = run(["scan", path.join(ROOT, "package.json")]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /not a folder/);
});

test("cli: --version reports the real package version", async () => {
  const pkg = JSON.parse(await readFile(path.join(ROOT, "package.json"), "utf-8"));
  assert.equal(run(["--version"]).stdout.trim(), pkg.version);
});

test("cli: a baseline with a malformed finding is rejected with a clear error", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "mcp-audit-badbase-"));
  try {
    const file = path.join(dir, "base.json");
    await writeFile(file, JSON.stringify({ target: "x", mode: "source", findings: [{ id: "a", severity: "info" }, { id: 5, severity: "spicy" }] }));
    const r = run(["scan", fixture("stdio-only"), "--baseline", file]);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /invalid finding at position 1/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("sarif: secret findings carry a line number region", () => {
  const r = run(["scan", fixture("secret-known"), "--format", "sarif"]);
  const sarif = JSON.parse(r.stdout);
  const results = sarif.runs[0].results.filter((x) => x.ruleId === "mcp-audit/secret-known-format");
  assert.ok(results.length > 0);
  for (const x of results) {
    const line = x.locations[0].physicalLocation.region?.startLine;
    assert.ok(Number.isInteger(line) && line > 0, `expected a startLine, got ${JSON.stringify(x.locations)}`);
  }
});

test("sarif: incomplete checks get their own rule, never filed as a vulnerability", () => {
  const sarif = JSON.parse(
    toSarif({
      target: ".",
      mode: "source",
      findings: [
        { id: "deps.incomplete", severity: "medium", title: "t", detail: "d", location: { file: "package.json" } },
        { id: "injection.role-marker.x", severity: "high", title: "t", detail: "d" },
        { id: "probe.slow.get_x.y", severity: "medium", title: "t", detail: "d" },
      ],
    })
  );
  const ids = sarif.runs[0].results.map((x) => x.ruleId);
  assert.deepEqual(ids, ["mcp-audit/scan-incomplete", "mcp-audit/prompt-injection", "mcp-audit/probe-slow"]);
  assert.ok(!ids.includes("mcp-audit/other"));
});
