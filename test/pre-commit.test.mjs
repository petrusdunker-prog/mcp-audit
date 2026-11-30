// Phase 13 step 3: pre-commit hook. It must check exactly what is being
// committed (the staged version), never print the key, and never clobber or
// get skipped by a hook the user already has.
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtemp, writeFile, readFile, mkdir, rm, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "dist", "cli.js");
const AWS = "AKIA" + "Q3EGRTYH5VZKLMNP";

let repo;
const git = (...args) => execFileSync("git", args, { cwd: repo, encoding: "utf-8", stdio: "pipe" });
const cli = (...args) => spawnSync("node", [CLI, ...args], { cwd: repo, encoding: "utf-8" });
const out = (r) => r.stdout + r.stderr;

beforeEach(async () => {
  repo = await mkdtemp(path.join(tmpdir(), "mcp-audit-hook-"));
  git("init", "-q");
  git("config", "user.email", "t@example.com");
  git("config", "user.name", "t");
  git("config", "core.autocrlf", "false");
  await writeFile(path.join(repo, "README.md"), "hi\n");
  git("add", "README.md");
  git("commit", "-qm", "init");
});
afterEach(async () => {
  await rm(repo, { recursive: true, force: true });
});

test("staged: a staged key blocks, is masked, and says how to fix it", async () => {
  await writeFile(path.join(repo, "config.ts"), `export const k = "${AWS}";\n`);
  git("add", "config.ts");
  const r = cli("staged");
  assert.equal(r.status, 1, out(r));
  assert.match(out(r), /AWS/);
  assert.ok(!out(r).includes(AWS) && !out(r).includes(AWS.slice(4)), "leaked the key");
  assert.match(out(r), /--no-verify/);
  assert.match(out(r), /audit-mcp: commit blocked/);
});

test("staged: reads the STAGED version, not the working copy", async () => {
  // Staged with a key, then removed from the working copy only: still blocked.
  await writeFile(path.join(repo, "a.ts"), `export const k = "${AWS}";\n`);
  git("add", "a.ts");
  await writeFile(path.join(repo, "a.ts"), "export const k = process.env.K;\n");
  assert.equal(cli("staged").status, 1);

  // Staged clean, key added afterwards but not staged: not part of this commit.
  git("add", "a.ts");
  await writeFile(path.join(repo, "a.ts"), `export const k = "${AWS}";\n`);
  const r = cli("staged");
  assert.equal(r.status, 0, out(r));
  assert.match(out(r), /no secrets in staged files/);
});

test("staged: .env blocks, .env.example doesn't; deleted files are ignored", async () => {
  await writeFile(path.join(repo, ".env.example"), "API_KEY=\n");
  git("add", ".env.example");
  assert.equal(cli("staged").status, 0);
  await writeFile(path.join(repo, ".env"), "API_KEY=abc\n");
  git("add", ".env");
  const r = cli("staged");
  assert.equal(r.status, 1);
  assert.match(out(r), /\.env is about to be committed/);

  git("commit", "-qm", "oops", "--no-verify");
  git("rm", "-q", "--cached", ".env");
  assert.equal(cli("staged").status, 0, "removing .env from git must not be blocked");
});

test("staged: outside a git repo is a clear error", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "mcp-audit-nogit-"));
  try {
    const r = spawnSync("node", [CLI, "staged"], { cwd: dir, encoding: "utf-8", env: { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(dir) } });
    assert.equal(r.status, 2);
    assert.match(out(r), /Not inside a git repository/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("init-hook: creates, is idempotent, and keeps an existing hook working", async () => {
  const hook = path.join(repo, ".git", "hooks", "pre-commit");
  let r = cli("init-hook");
  assert.equal(r.status, 0, out(r));
  assert.match(out(r), /Created/);
  const first = await readFile(hook, "utf-8");
  assert.match(first, /^#!\/bin\/sh\n/);
  assert.match(first, /audit-mcp@\d+\.\d+\.\d+ staged --fail-on high/);
  r = cli("init-hook");
  assert.match(out(r), /Already installed/);
  assert.equal(await readFile(hook, "utf-8"), first);

  // Someone else's hook that ends in exit 0: our block must run before it.
  await writeFile(hook, "#!/bin/sh\necho lint\nexit 0\n");
  r = cli("init-hook");
  assert.match(out(r), /existing/);
  const merged = await readFile(hook, "utf-8");
  assert.ok(merged.indexOf("audit-mcp") < merged.indexOf("exit 0"));
  assert.match(merged, /echo lint/);
  // Re-running with another threshold updates in place, no duplicate.
  cli("init-hook", "--fail-on", "medium");
  const updated = await readFile(hook, "utf-8");
  assert.equal(updated.split(">>> audit-mcp").length, 2);
  assert.match(updated, /--fail-on medium/);
});

test("init-hook: uses .husky/pre-commit when husky is set up", async () => {
  await mkdir(path.join(repo, ".husky"));
  const r = cli("init-hook");
  assert.equal(r.status, 0, out(r));
  assert.match(await readFile(path.join(repo, ".husky", "pre-commit"), "utf-8"), /audit-mcp/);
});

test("init-hook: a real git commit is blocked with a key and allowed without", async () => {
  cli("init-hook");
  // Point the hook at this build instead of the published version.
  const hook = path.join(repo, ".git", "hooks", "pre-commit");
  // The cached (--offline) attempt fails the way npx does with an empty
  // cache, so the online retry (pointed at this build) has to take over.
  const local = `node "${CLI.replace(/\\/g, "/")}"`;
  const text = (await readFile(hook, "utf-8"))
    .replace(/npx --yes --offline @petrusdunker\/audit-mcp@[\d.]+ staged/, "echo npm error not cached; false")
    .replace(/npx --yes @petrusdunker\/audit-mcp@[\d.]+/, local);
  assert.match(text, /echo npm error not cached/);
  assert.ok(text.includes(local));
  await writeFile(hook, text);

  await writeFile(path.join(repo, "k.ts"), `export const k = "${AWS}";\n`);
  git("add", "k.ts");
  const blocked = spawnSync("git", ["commit", "-m", "add key"], { cwd: repo, encoding: "utf-8" });
  assert.notEqual(blocked.status, 0, "commit with a key went through");
  assert.ok(!out(blocked).includes(AWS));
  assert.equal(git("rev-list", "--count", "HEAD").trim(), "1");

  await unlink(path.join(repo, "k.ts"));
  await writeFile(path.join(repo, "k.ts"), "export const k = process.env.K;\n");
  git("add", "k.ts");
  const ok = spawnSync("git", ["commit", "-m", "use env"], { cwd: repo, encoding: "utf-8" });
  assert.equal(ok.status, 0, out(ok));
  assert.equal(git("rev-list", "--count", "HEAD").trim(), "2");
});

test("staged: big and binary files are skipped (and said so), keys elsewhere still caught", async () => {
  await writeFile(path.join(repo, "big.json"), JSON.stringify({ k: `${AWS}`, pad: "x".repeat(2.5 * 1024 * 1024) }));
  await writeFile(path.join(repo, "bin.js"), Buffer.from([0x41, 0x00, 0x42]));
  await mkdir(path.join(repo, "sub dir"));
  await writeFile(path.join(repo, "sub dir", "ké y.ts"), `export const k = "${AWS}";\n`);
  git("add", "-A");
  const r = cli("staged", "--format", "json");
  const rep = JSON.parse(r.stdout);
  assert.equal(r.status, 1);
  const files = rep.findings.filter((f) => f.id.startsWith("secret.known.")).map((f) => f.location.file);
  assert.deepEqual(files, ["sub dir/ké y.ts"]);
  assert.match(rep.findings.find((f) => f.id === "staged.skipped").detail, /big\.json/);
  assert.match(rep.findings.find((f) => f.id === "staged.skipped").detail, /bin\.js/);
  assert.ok(!r.stdout.includes(AWS));
});
