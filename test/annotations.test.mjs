// Phase 12 step 6: tool annotations that contradict what the tool does.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkToolAnnotations } from "../dist/checks/annotationCheck.js";
import { checkToolFlows } from "../dist/checks/toolFlowCheck.js";
import { auditLive } from "../dist/index.js";

const ids = (fs) => fs.map((f) => `${f.severity}:${f.id}`).sort();

test("annotations: read-only label on a deleting/writing tool is high; destructiveHint:false on a deleter is medium", () => {
  const fs = checkToolAnnotations([
    { name: "delete_repo", annotations: { readOnlyHint: true } },
    { name: "update_issue", annotations: { readOnlyHint: true } },
    { name: "wipeCache", annotations: { destructiveHint: false } },
    { name: "drop_table" },
    { name: "list_repos", annotations: { readOnlyHint: true } },
    { name: "purge", annotations: { destructiveHint: true, readOnlyHint: false } },
  ]);
  assert.deepEqual(ids(fs), [
    "high:annotation.readonly-but-destructive.delete_repo",
    "high:annotation.readonly-but-mutating.update_issue",
    "low:annotation.destructive-unmarked.drop_table",
    "medium:annotation.destructive-marked-safe.wipeCache",
  ]);
});

test("annotations: only the description's opening verb counts ('does not delete anything' is fine)", () => {
  const fs = checkToolAnnotations([
    { name: "inspect", description: "Shows file info. Does not delete anything.", annotations: { readOnlyHint: true } },
    { name: "cleanup", description: "Deletes temporary files older than a day.", annotations: { readOnlyHint: true } },
  ]);
  assert.deepEqual(ids(fs), ["high:annotation.readonly-but-destructive.cleanup"]);
});

test("annotations: many unmarked deleting tools are grouped into one low finding", () => {
  const tools = Array.from({ length: 7 }, (_, i) => ({ name: `delete_thing_${i}` }));
  const fs = checkToolAnnotations(tools);
  assert.equal(fs.length, 1);
  assert.match(fs[0].title, /^7 deleting\/destroying tools have no destructiveHint$/);
});

test("annotations (scan): read from registerTool config and the legacy server.tool form, with location", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-ann-"));
  try {
    await writeFile(path.join(dir, "server.ts"), [
      'server.registerTool("delete_note", { description: "Deletes a note.", annotations: { readOnlyHint: true } }, async ({ id }) => ({ content: [] }));',
      'server.tool("drop_index", "Drops a search index.", { name: z.string() }, { destructiveHint: false }, async ({ name }) => ({ content: [] }));',
      'server.registerTool("get_note", { description: "Reads a note.", annotations: { readOnlyHint: true } }, async ({ id }) => ({ content: [] }));',
    ].join("\n"));
    const fs = (await checkToolFlows(dir)).filter((f) => f.id.startsWith("annotation."));
    assert.deepEqual(ids(fs), ["high:annotation.readonly-but-destructive.delete_note", "medium:annotation.destructive-marked-safe.drop_index"]);
    assert.equal(fs.find((f) => f.id.includes("delete_note")).location.line, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("annotations (live): a falsely read-only-labelled tool on a real server is flagged", async () => {
  const server = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "test-fixtures", "live-dynamic-probe", "server.ts");
  const r = await auditLive({ command: "npx", args: ["tsx", server] });
  const a = ids(r.findings.filter((f) => f.id.startsWith("annotation.")));
  assert.ok(a.includes("high:annotation.readonly-but-destructive.purge_cache"), a.join(", "));
  assert.ok(a.includes("low:annotation.destructive-unmarked.delete_everything"));
});

test("annotations: only a leading verb makes a read-only label a lie (get_post, trigger-resource-update are fine)", () => {
  const fs = checkToolAnnotations([
    { name: "get_post", description: "Gets a blog post.", annotations: { readOnlyHint: true } },
    { name: "trigger-resource-update", description: "Sends a resource-updated notification.", annotations: { readOnlyHint: true } },
    { name: "send_email", annotations: { readOnlyHint: true } },
  ]);
  assert.deepEqual(ids(fs), ["high:annotation.readonly-but-mutating.send_email"]);
});
