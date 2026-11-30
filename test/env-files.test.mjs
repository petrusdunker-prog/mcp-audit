// Phase 11 step 5: .env files that are committed, or one "git add ." away.
// Uses real throwaway git repositories.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { checkEnvFiles } from "../dist/checks/envFileCheck.js";

let root;
before(async () => { root = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-env-")); });
after(async () => { await rm(root, { recursive: true, force: true }); });

const git = (cwd, ...args) => execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...args], { cwd, stdio: "pipe" });
async function repo(name, files, { init = true, commit = [] } = {}) {
  const d = path.join(root, name);
  await mkdir(d, { recursive: true });
  for (const [rel, body] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(d, rel)), { recursive: true });
    await writeFile(path.join(d, rel), body);
  }
  if (init) {
    git(d, "init", "-q");
    for (const f of commit) git(d, "add", "-f", f);
    if (commit.length) git(d, "commit", "-q", "-m", "x");
  }
  return d;
}
const ids = (fs) => fs.map((f) => `${f.severity}:${f.id}`).sort();

test("env: a committed .env with values is high", async () => {
  const d = await repo("committed", { ".env": "API_KEY=abc123\n" }, { commit: [".env"] });
  assert.deepEqual(ids(await checkEnvFiles(d)), ["high:envfile.committed..env"]);
});

test("env: an untracked .env that .gitignore doesn't cover is medium", async () => {
  const d = await repo("unignored", { ".env": "API_KEY=abc123\n", ".gitignore": "node_modules\n" });
  assert.deepEqual(ids(await checkEnvFiles(d)), ["medium:envfile.not-ignored..env"]);
});

test("env: ignored .env, templates and empty files are fine", async () => {
  const d = await repo("fine", {
    ".env": "API_KEY=abc123\n",
    ".env.local": "X=1\n",
    ".gitignore": ".env*\n!.env.example\n",
    ".env.example": "API_KEY=\n",
    "packages/a/.env.sample": "API_KEY=changeme\n",
  }, { commit: [".gitignore", ".env.example", "packages/a/.env.sample"] });
  assert.deepEqual(await checkEnvFiles(d), []);
});

test("env: a committed .env with only empty values is not flagged", async () => {
  const d = await repo("emptyvals", { ".env": "# fill these in\nAPI_KEY=\nSECRET=\n" }, { commit: [".env"] });
  assert.deepEqual(await checkEnvFiles(d), []);
});

test("env: nested .env in a subfolder is found and committed state is exact", async () => {
  const d = await repo("nested", { "apps/web/.env.production": "NEXT_PUBLIC_X=1\nDB_URL=postgres://a\n", ".gitignore": "" }, { commit: ["apps/web/.env.production"] });
  assert.deepEqual(ids(await checkEnvFiles(d)), ["high:envfile.committed.apps/web/.env.production"]);
});

test("env: without git, falls back to .gitignore rules", async () => {
  const covered = await repo("nogit-ok", { ".env": "K=v\n", ".gitignore": "*.log\n.env\n" }, { init: false });
  const uncovered = await repo("nogit-bad", { ".env": "K=v\n" }, { init: false });
  assert.deepEqual(await checkEnvFiles(covered), []);
  assert.deepEqual(ids(await checkEnvFiles(uncovered)), ["medium:envfile.not-ignored..env"]);
});
