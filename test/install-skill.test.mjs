// Phase 13 step 2: the secure-ship skill ships in the package and installs
// pinned to this version, without clobbering a user's edited copy.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "dist", "cli.js");
const pkg = JSON.parse(await readFile(path.join(ROOT, "package.json"), "utf-8"));

function run(args, cwd = ROOT) {
  try {
    return { out: execFileSync("node", [CLI, ...args], { encoding: "utf-8", cwd, stdio: "pipe" }), status: 0 };
  } catch (err) {
    return { out: (err.stdout ?? "") + (err.stderr ?? ""), status: err.status };
  }
}

test("skill: SKILL.md has valid frontmatter and is in the published files", async () => {
  const text = await readFile(path.join(ROOT, "skills", "secure-ship", "SKILL.md"), "utf-8");
  const fm = text.match(/^---\r?\nname: (.+)\r?\ndescription: "(.+)"\r?\n---/);
  assert.ok(fm, "frontmatter");
  assert.equal(fm[1], "secure-ship");
  assert.ok(fm[2].length < 1024, "description under 1024 chars");
  assert.ok(pkg.files.includes("skills"));
  // Every CLI command the skill tells Claude to run must exist.
  for (const cmd of text.matchAll(/audit-mcp@latest (\w[\w-]*)/g)) {
    assert.equal(run([cmd[1], "--help"]).status, 0, `skill uses unknown command ${cmd[1]}`);
  }
  for (const flag of ["--history", "--format"]) assert.match(run(["scan", "--help"]).out, new RegExp(flag));
});

test("skill: install-skill pins the version and refuses to overwrite without --force", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "mcp-audit-skill-"));
  try {
    const r = run(["install-skill", "--dir", dir]);
    assert.equal(r.status, 0, r.out);
    const file = path.join(dir, "secure-ship", "SKILL.md");
    const text = await readFile(file, "utf-8");
    assert.ok(!text.includes("@latest"), "still unpinned");
    assert.ok(text.includes(`@petrusdunker/audit-mcp@${pkg.version} scan`));

    await writeFile(file, "my edits");
    const again = run(["install-skill", "--dir", dir]);
    assert.notEqual(again.status, 0);
    assert.match(again.out, /--force/);
    assert.equal(await readFile(file, "utf-8"), "my edits");

    assert.equal(run(["install-skill", "--dir", dir, "--force"]).status, 0);
    assert.notEqual(await readFile(file, "utf-8"), "my edits");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("skill: --project installs under ./.claude/skills", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "mcp-audit-skillproj-"));
  try {
    assert.equal(run(["install-skill", "--project"], dir).status, 0);
    await readFile(path.join(dir, ".claude", "skills", "secure-ship", "SKILL.md"), "utf-8");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
