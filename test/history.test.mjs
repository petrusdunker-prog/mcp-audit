// Phase 11 step 6: secrets that were deleted from the files but live on in
// git history. Real throwaway repos, fake runtime-built keys.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, mkdir, writeFile, rm, rename } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { auditSource } from "../dist/index.js";

let root;
before(async () => { root = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-hist-")); });
after(async () => { await rm(root, { recursive: true, force: true }); });

const rnd = (n) => Array.from({ length: n }, (_, i) => "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vWxYz"[(i * 7 + n) % 32]).join("");
const KEY = "sk-" + "ant-api03-" + rnd(93) + "AA";
const OFFLINE = { MCP_AUDIT_OSV_URL: "http://127.0.0.1:1/x", MCP_AUDIT_OSV_TIMEOUT_MS: "100" };
const git = (cwd, ...a) => execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { cwd, stdio: "pipe" });

async function scan(dir, opts) {
  Object.assign(process.env, OFFLINE);
  try { return await auditSource(dir, opts); } finally { for (const k of Object.keys(OFFLINE)) delete process.env[k]; }
}
async function newRepo(name) {
  const d = path.join(root, name);
  await mkdir(d, { recursive: true });
  git(d, "init", "-q");
  return d;
}
const hist = (r) => r.findings.filter((f) => f.id.startsWith("history.secret."));

test("history: a key committed then deleted is critical, with commit and masked value", async () => {
  const d = await newRepo("deleted");
  await writeFile(path.join(d, "config.ts"), `export const k = "${KEY}";\n`);
  git(d, "add", "."); git(d, "commit", "-q", "-m", "add key");
  await writeFile(path.join(d, "config.ts"), "export const k = process.env.ANTHROPIC_API_KEY;\n");
  git(d, "commit", "-qam", "remove key");

  const plain = await scan(d);
  assert.equal(plain.findings.filter((f) => f.severity === "critical").length, 0, "without --history the current files look clean");

  const r = await scan(d, { history: true });
  const h = hist(r);
  assert.equal(h.length, 1);
  assert.equal(h[0].severity, "critical");
  assert.match(h[0].title, /Anthropic API key is still in git history \(deleted from config\.ts\)/);
  assert.match(h[0].detail, /commit [0-9a-f]{8}/);
  assert.ok(!JSON.stringify(r).includes(KEY), "value must never appear");
});

test("history: a key still in the files is reported once (by the normal check), not twice", async () => {
  const d = await newRepo("present");
  await writeFile(path.join(d, "config.ts"), `export const k = "${KEY}";\n`);
  git(d, "add", "."); git(d, "commit", "-q", "-m", "x");
  const r = await scan(d, { history: true });
  assert.equal(hist(r).length, 0);
  assert.equal(r.findings.filter((f) => f.id.startsWith("secret.known.")).length, 1);
});

test("history: a renamed file still holding the key is not double-reported", async () => {
  const d = await newRepo("renamed");
  await writeFile(path.join(d, "old.ts"), `export const k = "${KEY}";\n`);
  git(d, "add", "."); git(d, "commit", "-q", "-m", "x");
  await rename(path.join(d, "old.ts"), path.join(d, "new.ts"));
  git(d, "add", "-A"); git(d, "commit", "-q", "-m", "rename");
  const r = await scan(d, { history: true });
  assert.equal(hist(r).length, 0);
});

test("history: not a git repo -> INCOMPLETE, not clean", async () => {
  const d = path.join(root, "nogit");
  await mkdir(d, { recursive: true });
  await writeFile(path.join(d, "a.ts"), "export {};\n");
  const r = await scan(d, { history: true });
  const f = r.findings.find((x) => x.id === "history.incomplete");
  assert.ok(f);
  assert.equal(f.severity, "medium");
});

test("history: the commit limit is reported as INCOMPLETE", async () => {
  const d = await newRepo("many");
  for (let i = 0; i < 3; i++) { await writeFile(path.join(d, "f.txt"), String(i)); git(d, "add", "."); git(d, "commit", "-q", "-m", String(i)); }
  process.env.MCP_AUDIT_HISTORY_MAX_COMMITS = "2";
  try {
    const r = await scan(d, { history: true });
    assert.ok(r.findings.some((f) => f.id === "history.incomplete" && /stopped after 2 commit/.test(f.title)));
  } finally { delete process.env.MCP_AUDIT_HISTORY_MAX_COMMITS; }
});

test("gitleaks: requested but not installed -> INCOMPLETE with install hint", async () => {
  const d = await newRepo("gl");
  await writeFile(path.join(d, "a.ts"), "export {};\n");
  process.env.MCP_AUDIT_GITLEAKS = path.join(root, "no-such-gitleaks-binary");
  try {
    const r = await scan(d, { gitleaks: true });
    const f = r.findings.find((x) => x.id === "gitleaks.incomplete");
    assert.ok(f);
    assert.match(f.detail, /not installed|no gitleaks binary/);
  } finally { delete process.env.MCP_AUDIT_GITLEAKS; }
});

test("history: scanning a SUBFOLDER resolves paths from the repo root (no false 'deleted')", async () => {
  const d = await newRepo("sub");
  await mkdir(path.join(d, "pkg"), { recursive: true });
  await writeFile(path.join(d, "pkg", "config.ts"), `export const k = "${KEY}";\n`);
  await writeFile(path.join(d, "other.ts"), "export {};\n");
  git(d, "add", "."); git(d, "commit", "-q", "-m", "x");
  const r = await scan(path.join(d, "pkg"), { history: true });
  assert.equal(hist(r).length, 0, "key is still present, so it must not be reported as history-only");
});

test("history: a file renamed in a later commit is not reported as deleted (checked via git)", async () => {
  const { checkGitHistory } = await import("../dist/checks/historyCheck.js");
  const d = await newRepo("renamed-direct");
  await writeFile(path.join(d, "country.html"), `<script>const k = "${KEY}";</script>\n`);
  git(d, "add", "."); git(d, "commit", "-q", "-m", "x");
  git(d, "mv", "country.html", "index.html"); git(d, "commit", "-q", "-m", "rename");
  const fs = await checkGitHistory(d);
  assert.equal(fs.filter((f) => f.id.startsWith("history.secret.")).length, 0);
});
