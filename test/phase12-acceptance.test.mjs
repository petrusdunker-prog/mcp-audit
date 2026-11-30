// Phase 12 "done when": every check catches its vulnerable example and stays
// quiet (no critical/high) on the fixed one, and every Phase 12 finding
// carries a confidence level.
import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkToolFlows } from "../dist/checks/toolFlowCheck.js";

const fx = (n) => path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "test-fixtures", n);
const PHASE12 = /^(toolflow\.(command-injection|path-traversal|ssrf)|net\.|annotation\.|injection\.(role-marker|override-language|hidden-unicode))/;
const PAIRS = [
  ["toolflow-cmd-vulnerable", "toolflow-cmd-fixed", "command-injection"],
  ["toolflow-fs-vulnerable", "toolflow-fs-fixed", "path-traversal"],
  ["toolflow-ssrf-vulnerable", "toolflow-ssrf-fixed", "ssrf"],
];

for (const [bad, good, kind] of PAIRS) {
  test(`phase 12: ${kind} caught in ${bad}, nothing critical/high in ${good}`, async () => {
    const b = (await checkToolFlows(fx(bad))).filter((f) => f.id.startsWith(`toolflow.${kind}.`));
    const g = (await checkToolFlows(fx(good))).filter((f) => f.id.startsWith(`toolflow.${kind}.`));
    assert.ok(b.some((f) => f.severity === "critical" || f.severity === "high"));
    assert.deepEqual(g.filter((f) => f.severity === "critical" || f.severity === "high").map((f) => f.title), []);
  });
}

test("phase 12: every Phase 12 finding on the vulnerable fixtures has a confidence level", async () => {
  const all = [];
  for (const d of ["toolflow-cmd-vulnerable", "toolflow-fs-vulnerable", "toolflow-ssrf-vulnerable", "toolflow-crossfile", "toolflow-class"]) all.push(...(await checkToolFlows(fx(d))));
  const p12 = all.filter((f) => PHASE12.test(f.id));
  assert.ok(p12.length >= 15);
  assert.deepEqual(p12.filter((f) => !f.confidence).map((f) => f.id), []);
});
