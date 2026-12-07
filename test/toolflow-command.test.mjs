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

test("toolflow/low-level Server: destructured request.params and dispatch tables are followed; the tool name is not input", async () => {
  const all = await checkToolFlows(fx("toolflow-lowlevel"));
  const cmd = flows(all);
  const titles = cmd.map((f) => f.title);
  assert.ok(titles.some((t) => t.includes('"(CallTool handler)"') && t.includes("execSync")), `renamed arguments + cast: ${titles.join(" | ")}`);
  assert.ok(titles.some((t) => t.includes('"deploy_env"')), `dispatch table entry named by its key: ${titles.join(" | ")}`);
  assert.ok(!titles.some((t) => t.includes('"uptime"')), "a table entry with no input sink is clean");
  // Only one execSync in handler 1 carries input: the grep, not the logger.
  const lines = cmd.filter((f) => f.title.includes('"(CallTool handler)"')).map((f) => f.location.line);
  assert.deepEqual(lines, [18], `only the grep line: ${lines}`);
  const fsFlows = all.filter((f) => f.id.startsWith("toolflow.path-traversal."));
  assert.ok(fsFlows.some((f) => f.location.line === 30), `params -> arguments in two steps: ${fsFlows.map((f) => f.location.line)}`);
});

test("toolflow/cleaning: lookup tables, clean helpers, encoded URLs, single-quote escapes and fixed programs; their look-alikes still flagged", async () => {
  const cmd = flows(await checkToolFlows(fx("toolflow-cleaning")));
  const tools = [...new Set(cmd.map((f) => f.title.match(/Tool "([^"]+)"/)[1]))].sort();
  assert.deepEqual(tools, ["apply_theme_loose", "open_link", "play", "say"], cmd.map((f) => f.title).join(" | "));
  const play = cmd.filter((f) => f.title.includes('"play"'));
  assert.equal(play.length, 1, `play: only the shell string, not execFile(p.cmd): ${play.map((f) => f.title).join(" | ")}`);
  assert.match(play[0].title, /exec\(/);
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
