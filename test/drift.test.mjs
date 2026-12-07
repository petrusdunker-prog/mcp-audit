// Unit tests for the diff classification logic itself (step 1 of the
// drift-detection phase) — synthetic reports, not real fixtures, since this
// is purely about diffReports()'s behavior given two finding sets.
import { test } from "node:test";
import assert from "node:assert/strict";
import { diffReports, printDrift, driftToJson } from "../dist/drift.js";

function report(target, mode, findings) {
  return { target, mode, findings };
}

function finding(id, severity, overrides = {}) {
  return { id, severity, title: id, detail: id, ...overrides };
}

test("identical reports produce no drift", () => {
  const a = report("repo", "source", [finding("auth.stdio-only", "info")]);
  const b = report("repo", "source", [finding("auth.stdio-only", "info")]);
  const drift = diffReports(a, b);
  assert.equal(drift.entries.length, 0);
  assert.equal(drift.summary.newCount, 0);
  assert.equal(drift.summary.resolvedCount, 0);
  assert.equal(drift.summary.highestNewSeverity, null);
});

test("a newly-appearing finding is classified new", () => {
  const baseline = report("repo", "source", [finding("deps.vuln.lodash", "high")]);
  const current = report("repo", "source", [
    finding("deps.vuln.lodash", "high"),
    finding("deps.vuln.zod", "critical"),
  ]);
  const drift = diffReports(baseline, current);
  assert.equal(drift.summary.newCount, 1);
  assert.equal(drift.summary.resolvedCount, 0);
  assert.equal(drift.summary.highestNewSeverity, "critical");
  assert.equal(drift.entries[0].status, "new");
  assert.equal(drift.entries[0].finding.id, "deps.vuln.zod");
});

test("a finding that disappears is classified resolved", () => {
  const baseline = report("repo", "source", [
    finding("deps.vuln.lodash", "high"),
    finding("deps.vuln.zod", "critical"),
  ]);
  const current = report("repo", "source", [finding("deps.vuln.lodash", "high")]);
  const drift = diffReports(baseline, current);
  assert.equal(drift.summary.newCount, 0);
  assert.equal(drift.summary.resolvedCount, 1);
  assert.equal(drift.summary.highestNewSeverity, null);
  assert.equal(drift.entries[0].status, "resolved");
  assert.equal(drift.entries[0].finding.id, "deps.vuln.zod");
});

test("auth posture worsening shows as a loud new HIGH plus a quiet resolved INFO", () => {
  const baseline = report("repo", "source", [finding("auth.http-auth-pattern-found", "info")]);
  const current = report("repo", "source", [finding("auth.http-no-auth-pattern", "high")]);
  const drift = diffReports(baseline, current);
  assert.equal(drift.summary.newCount, 1);
  assert.equal(drift.summary.resolvedCount, 1);
  assert.equal(drift.summary.highestNewSeverity, "high");
  // sorted worst-first: the new HIGH finding leads, not the resolved info one
  assert.equal(drift.entries[0].status, "new");
  assert.equal(drift.entries[0].finding.severity, "high");
});

test("a baseline scanned from a different target is still diffed, not rejected", () => {
  const baseline = report("./old-path", "source", [finding("auth.stdio-only", "info")]);
  const current = report("./new-path", "source", [finding("auth.stdio-only", "info")]);
  const drift = diffReports(baseline, current);
  assert.equal(drift.baselineTarget, "./old-path");
  assert.equal(drift.target, "./new-path");
  assert.equal(drift.entries.length, 0);
});

test("printDrift and driftToJson don't throw on empty or populated drift", () => {
  const empty = diffReports(report("r", "source", []), report("r", "source", []));
  const populated = diffReports(
    report("r", "source", [finding("x", "low")]),
    report("r", "source", [finding("y", "critical")])
  );
  assert.doesNotThrow(() => printDrift(empty));
  assert.doesNotThrow(() => printDrift(populated));
  assert.doesNotThrow(() => JSON.parse(driftToJson(populated)));
});

// 0.6.0: an id that stays but gets more severe (a dependency gaining a
// critical CVE keeps the id deps.vuln.<pkg>) used to count as unchanged.
test("drift: same id at a higher severity is WORSE and counts as new for the summary", () => {
  const a = report("repo", "source", [finding("deps.vuln.zod", "low"), finding("net.cors-any-origin", "high")]);
  const b = report("repo", "source", [finding("deps.vuln.zod", "critical"), finding("net.cors-any-origin", "medium")]);
  const drift = diffReports(a, b);
  assert.equal(drift.entries.length, 1, "a severity drop is not reported");
  assert.equal(drift.entries[0].status, "worse");
  assert.equal(drift.entries[0].wasSeverity, "low");
  assert.equal(drift.summary.worseCount, 1);
  assert.equal(drift.summary.newCount, 0);
  assert.equal(drift.summary.highestNewSeverity, "critical");
});

test("drift: the CLI gate fails on a finding that got worse", async () => {
  const { spawnSync } = await import("node:child_process");
  const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const path = (await import("node:path")).default;
  const { fileURLToPath } = await import("node:url");
  const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
  const env = { ...process.env, MCP_AUDIT_OSV_URL: "http://127.0.0.1:1/x", MCP_AUDIT_OSV_TIMEOUT_MS: "100" };
  const dir = await mkdtemp(path.join(tmpdir(), "mcp-audit-worse-"));
  try {
    await writeFile(path.join(dir, "k.ts"), `export const k = "${"AKIA" + "Q3EGRTYH5VZKLMNP"}";\n`);
    const scan = (...a) => spawnSync("node", [CLI, "scan", dir, ...a], { encoding: "utf-8", env });
    const now = JSON.parse(scan("--format", "json").stdout);
    const key = now.findings.find((f) => f.id.startsWith("secret.known."));
    assert.ok(key && (key.severity === "high" || key.severity === "critical"));
    const base = path.join(dir, "..", path.basename(dir) + "-baseline.json");
    await writeFile(base, JSON.stringify({ ...now, findings: now.findings.map((f) => (f.id === key.id ? { ...f, severity: "low" } : f)) }));
    const r = scan("--baseline", base, "--fail-on", "high");
    assert.equal(r.status, 1, r.stdout);
    assert.match(r.stdout, /WORSE .*\(was LOW\)/);
    assert.equal(scan("--baseline", base).status, 0);
    await rm(base, { force: true });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
