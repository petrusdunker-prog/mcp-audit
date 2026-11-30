// Phase 12 step 1: tool input reaching a shell or eval. Vulnerable/fixed
// fixture pair, read as text only.
import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkToolFlows } from "../dist/checks/toolFlowCheck.js";

const fx = (n) => path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "test-fixtures", n);
const flows = (fs) => fs.filter((f) => f.id.startsWith("toolflow.command-injection."));

test("toolflow/command: every vulnerable tool is flagged, with the right severity and confidence", async () => {
  const fs = flows(await checkToolFlows(fx("toolflow-cmd-vulnerable")));
  const byTool = Object.fromEntries(fs.map((f) => [f.title.match(/Tool "([^"]+)"/)[1], f]));
  assert.deepEqual(Object.keys(byTool).sort(), ["(CallTool handler)", "calc", "launch", "ping", "run_command", "run_git", "script"].sort());
  assert.equal(byTool.run_git.severity, "critical");
  assert.equal(byTool.run_git.confidence, "high");
  assert.equal(byTool.ping.severity, "high");
  assert.equal(byTool.ping.confidence, "medium");
  assert.match(byTool.run_command.detail, /through the helper runIt\(\)/);
  assert.equal(byTool.calc.severity, "critical");
  assert.match(byTool.script.title, /spawn\("sh"/);
  assert.match(byTool.launch.title, /choose which program runs/);
  for (const f of fs) assert.ok(f.location.line > 0);
});

test("toolflow/command: the fixed versions raise nothing critical/high; the allowlist case is lowered", async () => {
  const fs = flows(await checkToolFlows(fx("toolflow-cmd-fixed")));
  assert.deepEqual(fs.filter((f) => f.severity === "critical" || f.severity === "high").map((f) => f.title), []);
  const sub = fs.find((f) => f.title.includes('"git_sub"'));
  assert.ok(sub, "allowlisted shell use is still reported");
  assert.equal(sub.confidence, "low");
  assert.equal(sub.severity, "medium");
  assert.equal(fs.length, 1, fs.map((f) => f.title).join(" | "));
});

test("toolflow/command: constant tool names, wrapped handlers and imported helpers (2 hops) are followed", async () => {
  const fs = flows(await checkToolFlows(fx("toolflow-crossfile")));
  const byFile = Object.fromEntries(fs.map((f) => [f.location.file, f]));
  assert.deepEqual(Object.keys(byFile).sort(), ["src/tools/archive.ts", "src/tools/report.ts"]);
  assert.match(byFile["src/tools/archive.ts"].title, /Tool "archive_folder"/);
  assert.match(byFile["src/tools/archive.ts"].detail, /through the helper archive\(\)/);
  assert.match(byFile["src/tools/report.ts"].title, /Tool "\(CallTool handler\)"/);
  assert.match(byFile["src/tools/report.ts"].detail, /through the helper handleTool\(\)/);
});

test("toolflow/command: class-based servers: this.method() and this.#private are followed", async () => {
  const fs = flows(await checkToolFlows(fx("toolflow-class")));
  const via = fs.map((f) => f.detail.match(/through the helper ([^(]+)\(\)/)?.[1]).sort();
  assert.deepEqual(via, ["#count", "getLastCommit"]);
  for (const f of fs) assert.equal(f.severity, "high");
});
