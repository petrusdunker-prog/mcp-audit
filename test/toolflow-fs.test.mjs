// Phase 12 step 2: tool input reaching file paths (path traversal).
import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkToolFlows } from "../dist/checks/toolFlowCheck.js";

const fx = (n) => path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "test-fixtures", n);
const flows = (fs) => fs.filter((f) => f.id.startsWith("toolflow.path-traversal."));
const tool = (f) => f.title.match(/Tool "([^"]+)"/)[1];

test("toolflow/fs: every unguarded file tool is flagged; writes/deletes are critical", async () => {
  const fs = flows(await checkToolFlows(fx("toolflow-fs-vulnerable")));
  const by = Object.fromEntries(fs.map((f) => [tool(f), f]));
  assert.deepEqual(Object.keys(by).sort(), ["delete_note", "list_dir", "move_note", "read_file", "write_note"]);
  assert.equal(by.read_file.severity, "high");
  assert.equal(by.read_file.confidence, "high");
  assert.equal(by.write_note.severity, "critical");
  assert.equal(by.delete_note.severity, "critical");
  assert.equal(by.move_note.severity, "critical");
  assert.match(by.list_dir.detail, /through the helper listFolder\(\)/);
  assert.match(by.read_file.detail, /\.\.\/\.\.\/\.ssh/);
});

test("toolflow/fs: guarded versions raise nothing; resolve + startsWith(root + sep) that throws is a full check", async () => {
  const fs = flows(await checkToolFlows(fx("toolflow-fs-fixed")));
  assert.deepEqual(fs.map(tool), []);
});

test("toolflow/gates: near-misses of a strict check are still reported", async () => {
  const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
  const os = await import("node:os");
  const dir = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-gates-"));
  try {
    await writeFile(path.join(dir, "server.ts"), [
      'import * as fs from "node:fs";',
      'import * as path from "node:path";',
      'const ROOT = "/srv/files";',
      'const BLOCKED = new Set(["169.254.169.254"]);',
      'const ALLOWED = new Set(["docs.example.com"]);',
      // 1. strict: no finding
      'server.tool("strict_read", { f: z.string() }, async ({ f }) => { const full = path.resolve(ROOT, f); if (!full.startsWith(ROOT + path.sep)) throw new Error("no"); return { content: [{ type: "text", text: fs.readFileSync(full, "utf8") }] }; });',
      // 2. no separator: /srv/files-evil passes -> still reported (lowered)
      'server.tool("weak_read", { f: z.string() }, async ({ f }) => { const full = path.resolve(ROOT, f); if (!full.startsWith(ROOT)) throw new Error("no"); return { content: [{ type: "text", text: fs.readFileSync(full, "utf8") }] }; });',
      // 3. the check doesn't gate anything (just logs)
      'server.tool("log_only", { f: z.string() }, async ({ f }) => { const full = path.resolve(ROOT, f); if (!full.startsWith(ROOT + path.sep)) console.warn("outside"); return { content: [{ type: "text", text: fs.readFileSync(full, "utf8") }] }; });',
      // 4. a deny-list is not an allowlist
      'server.tool("deny_fetch", { url: z.string() }, async ({ url }) => { const u = new URL(url); if (BLOCKED.has(u.hostname)) throw new Error("no"); return { content: [{ type: "text", text: await (await fetch(url)).text() }] }; });',
      // 5. allowlist: no finding
      'server.tool("allow_fetch", { url: z.string() }, async ({ url }) => { const u = new URL(url); if (!ALLOWED.has(u.hostname)) throw new Error("no"); return { content: [{ type: "text", text: await (await fetch(url)).text() }] }; });',
    ].join("\n"));
    const got = (await checkToolFlows(dir)).filter((f) => /^toolflow\.(path-traversal|ssrf)\./.test(f.id)).map((f) => f.title.match(/Tool "([^"]+)"/)[1]).sort();
    assert.deepEqual(got, ["deny_fetch", "log_only", "weak_read"]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("toolflow: a local helper named like an fs/child_process function is not a sink", async () => {
  const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
  const os = await import("node:os");
  const dir = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-local-"));
  try {
    await writeFile(path.join(dir, "server.ts"), [
      'import { readFileSync } from "node:fs";',
      'import { spawn } from "node:child_process";',
      "function truncate(text: string) { return text.slice(0, 10); }",
      "function exec(q: string) { return q.toUpperCase(); }",
      'server.registerTool("t", {}, async ({ text, q }) => ({ content: [{ type: "text", text: truncate(text) + exec(q) }] }));',
    ].join("\n"));
    const fs = (await checkToolFlows(dir)).filter((f) => f.id.startsWith("toolflow.") && f.severity !== "info");
    assert.deepEqual(fs.map((f) => f.title), []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("toolflow: aliased imports and promisify(exec) are still caught", async () => {
  const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
  const os = await import("node:os");
  const dir = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-alias-"));
  try {
    await writeFile(path.join(dir, "server.ts"), [
      'import { exec } from "node:child_process";',
      'import { promisify } from "node:util";',
      'import { readFile as rf } from "node:fs/promises";',
      "const execAsync = promisify(exec);",
      'server.registerTool("a", {}, async ({ cmd }) => { await execAsync(`run ${cmd}`); return { content: [] }; });',
      'server.registerTool("b", {}, async ({ p }) => ({ content: [{ type: "text", text: await rf(p, "utf8") }] }));',
    ].join("\n"));
    const ids = (await checkToolFlows(dir)).filter((f) => f.severity !== "info").map((f) => f.id.split(".")[1]).sort();
    assert.deepEqual(ids, ["command-injection", "path-traversal"]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("toolflow: a check on an UNRELATED input doesn't lower a finding", async () => {
  const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
  const os = await import("node:os");
  const dir = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-unrel-"));
  try {
    await writeFile(path.join(dir, "server.ts"), [
      'import fs from "node:fs";',
      'server.registerTool("render", {}, async ({ formats, outDir }) => {',
      '  if (formats.includes("pdf")) { /* format choice, not a path check */ }',
      "  fs.mkdirSync(outDir, { recursive: true });",
      "  return { content: [] };",
      "});",
    ].join("\n"));
    const f = (await checkToolFlows(dir)).find((x) => x.id.startsWith("toolflow.path-traversal."));
    assert.ok(f);
    assert.equal(f.severity, "medium", "mkdir is its own, smaller category");
    assert.match(f.title, /creates folders/);
    assert.notEqual(f.confidence, "low", "the unrelated formats check must not lower it");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// Phase 13 step 1 (found by audit-mcp scanning itself): a helper that does
// the recommended containment check must count, or following our own fix
// advice would still be flagged.
test("toolflow/fs: path-guard helpers are recognised, fake ones are not", async () => {
  const fs = flows(await checkToolFlows(fx("toolflow-fs-guards")));
  const by = Object.fromEntries(fs.map((f) => [tool(f), f]));
  assert.equal(by.read_guarded, undefined, "strict guard (imported) should clear it");
  assert.equal(by.read_many_guarded, undefined, "files.map(f => guard(f)) should clear it");
  assert.ok(by.write_prefix_checked, "a bare startsWith prefix check is still reported");
  assert.equal(by.write_prefix_checked.confidence, "low");
  assert.notEqual(by.write_prefix_checked.severity, "critical");
  assert.ok(by.read_fake_guard, "path.relative without a .. check is not a guard");
  assert.equal(by.read_fake_guard.severity, "high");
});

test("toolflow: the condition of `c ? a : b` is not the value", async () => {
  const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
  const os = await import("node:os");
  const dir = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-cond-"));
  try {
    await writeFile(path.join(dir, "server.ts"), [
      'import { readFileSync } from "node:fs";',
      'server.registerTool("pick", { description: "x" }, async ({ file, useB }) => {',
      '  const p = file.length > 3 ? "/etc/a.txt" : "/etc/b.txt";',
      '  const q = useB ? file : "/etc/c.txt";',
      '  return { content: [{ type: "text", text: readFileSync(p, "utf-8") + readFileSync(q, "utf-8") }] };',
      "});",
    ].join("\n"));
    const fs = flows(await checkToolFlows(dir));
    assert.equal(fs.length, 1, fs.map((f) => f.title).join("; "));
    assert.match(fs[0].detail + fs[0].title, /readFileSync/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
