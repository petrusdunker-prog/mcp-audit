// 0.6.0: an audit that couldn't run must not pass a CI gate. A live
// connection failure was MEDIUM, so `--fail-on high` exited 0 having
// checked nothing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { failsGate } from "../dist/severity.js";

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const run = (...a) => spawnSync("node", [CLI, ...a], { encoding: "utf-8", env: { ...process.env, MCP_AUDIT_LIVE_TIMEOUT_MS: "5000" } });

test("fail-closed: failsGate fails on an incomplete finding at any threshold", () => {
  const r = (f) => ({ target: "t", mode: "live", findings: [f] });
  assert.equal(failsGate(r({ id: "a", severity: "medium", title: "", detail: "" }), "high"), false);
  assert.equal(failsGate(r({ id: "a", severity: "medium", title: "", detail: "", incomplete: true }), "critical"), true);
  assert.equal(failsGate(r({ id: "a", severity: "high", title: "", detail: "" }), "high"), true);
});

test("fail-closed: live and probe that can't start the server fail every --fail-on level", () => {
  for (const level of ["critical", "high", "medium"]) {
    const live = run("live", "--fail-on", level, process.execPath, "does-not-exist.js");
    assert.equal(live.status, 1, `live --fail-on ${level}: ${live.stdout}`);
    assert.match(live.stdout, /INCOMPLETE/);
    const probe = run("probe", "--fail-on", level, process.execPath, "does-not-exist.js");
    assert.equal(probe.status, 1, `probe --fail-on ${level}: ${probe.stdout}`);
  }
  // Without a gate it's still a report, not an error.
  assert.equal(run("live", process.execPath, "does-not-exist.js").status, 0);
  // JSON keeps the flag, so other tools can gate on it too.
  const json = JSON.parse(run("live", "--format", "json", process.execPath, "does-not-exist.js").stdout);
  assert.equal(json.findings.find((f) => f.id === "live.connect-failed").incomplete, true);
});
