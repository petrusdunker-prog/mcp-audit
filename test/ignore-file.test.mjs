// Phase 13.5 step 3: .audit-mcp-ignore. Accepting a finding must need a
// reason, must expire when asked to, and must never hide silently.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync, execFileSync } from "node:child_process";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseIgnore, applyIgnore, tooBroad } from "../dist/ignore.js";

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const AWS = "AKIA" + "Q3EGRTYH5VZKLMNP";
const OFFLINE = { ...process.env, MCP_AUDIT_OSV_URL: "http://127.0.0.1:1/x", MCP_AUDIT_OSV_TIMEOUT_MS: "100" };
const f = (id, severity = "high") => ({ id, severity, title: id, detail: "" });

test("ignore: rules need a reason; expired rules stop working; ignore.* can't be hidden", () => {
  const p = parseIgnore(
    ["# accepted", "secret.known.* : fake keys in fixtures", "toolflow.ssrf.*", "net.* : behind a VPN until 2020-01-01", "ignore.* : hide warnings", "deps.vuln.zod : upgrade pending until 2999-01-01"].join("\n"),
    ".audit-mcp-ignore",
    "2026-11-30"
  );
  assert.deepEqual(p.rules.map((r) => r.pattern), ["secret.known.*", "deps.vuln.zod"]);
  assert.deepEqual(p.problems.map((x) => x.id.split(".")[1]).sort(), ["expired", "no-reason"]);

  const out = applyIgnore({ target: ".", mode: "source", findings: [f("secret.known.aws.a.ts.1"), f("toolflow.ssrf.x"), f("secret.summary", "info"), f("net.cors-any-origin")] }, p);
  const ids = out.findings.map((x) => x.id);
  assert.ok(!ids.includes("secret.known.aws.a.ts.1"), "accepted finding still shown");
  assert.ok(ids.includes("toolflow.ssrf.x"), "rule without a reason was applied");
  assert.ok(ids.includes("net.cors-any-origin"), "expired rule was applied");
  assert.ok(ids.includes("secret.summary"), "info findings are never hidden");
  assert.match(out.findings.find((x) => x.id === "ignore.summary").title, /1 finding\(s\) hidden/);
  assert.match(out.findings.find((x) => x.id === "ignore.unused").detail, /Lines 6/);
});

test("ignore: scan and the pre-commit check both respect the file; --no-ignore and --show-ids work", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "mcp-audit-ignore-"));
  try {
    await writeFile(path.join(dir, "fixture.ts"), `export const k = "${AWS}";\n`);
    const scan = (...a) => spawnSync("node", [CLI, "scan", dir, ...a], { encoding: "utf-8", env: OFFLINE });

    const ids = scan("--show-ids").stdout;
    const id = ids.match(/id: (secret\.known\.\S+)/)[1];
    await writeFile(path.join(dir, ".audit-mcp-ignore"), `${id.replace(/\.[0-9a-f]{10}$/, ".*")} : fake key used by our tests\n`);

    const hidden = scan("--fail-on", "high");
    assert.equal(hidden.status, 0, hidden.stdout);
    assert.match(hidden.stdout, /1 finding\(s\) hidden by \.audit-mcp-ignore/);
    assert.ok(!hidden.stdout.includes("Likely AWS"));

    const all = scan("--no-ignore", "--fail-on", "high");
    assert.equal(all.status, 1);
    assert.match(all.stdout, /Likely AWS/);

    const git = (...a) => execFileSync("git", a, { cwd: dir, stdio: "pipe" });
    git("init", "-q");
    git("add", "fixture.ts", ".audit-mcp-ignore");
    const staged = (...a) => spawnSync("node", [CLI, "staged", ...a], { cwd: dir, encoding: "utf-8" });
    assert.equal(staged().status, 0, "hook ignored the accepted key");
    assert.equal(staged("--no-ignore").status, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 0.6.0: the ignore file lives in the scanned folder, so the code's author
// writes it too. "* : fine" hid a CRITICAL command injection and passed CI.
test("ignore: rules that hide everything or a whole check are refused", () => {
  for (const p of ["*", "**", "*.x", "toolflow.*", "toolflow.*.*", "secret.?*", "TOOLFLOW.cmd"]) assert.ok(tooBroad(p), p);
  for (const p of ["secret.known.*", "secret.*.test-fixtures/*", "toolflow.ssrf.src/proxy.ts.*", "deps.vuln.zod"]) assert.ok(!tooBroad(p), p);
  const parsed = parseIgnore("* : fine\ntoolflow.* : trusted\n");
  assert.equal(parsed.rules.length, 0);
  assert.deepEqual(parsed.problems.map((x) => x.id), ["ignore.too-broad.1", "ignore.too-broad.2"]);
  const out = applyIgnore({ target: ".", mode: "source", findings: [f("toolflow.command-injection.a.js.4", "critical")] }, parsed);
  assert.ok(out.findings.some((x) => x.id === "toolflow.command-injection.a.js.4"), "a too-broad rule still hid the finding");
});

test("ignore: a hidden HIGH/CRITICAL is named in a LOW line, not an info footnote", () => {
  const parsed = parseIgnore("toolflow.command-injection.* : reviewed\nsecret.generic.* : fixtures\n");
  const out = applyIgnore({ target: ".", mode: "source", findings: [f("toolflow.command-injection.a.js.4", "critical"), f("secret.generic.t.js.1", "medium")] }, parsed);
  const s = out.findings.find((x) => x.id === "ignore.summary");
  assert.equal(s.severity, "low");
  assert.match(s.title, /2 finding\(s\) hidden .*including 1 CRITICAL/);
  const mild = applyIgnore({ target: ".", mode: "source", findings: [f("secret.generic.t.js.1", "medium")] }, parsed);
  assert.equal(mild.findings.find((x) => x.id === "ignore.summary").severity, "info");
});

test("ignore: --ignore-file replaces the folder's file; bad use exits 2", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "mcp-audit-ignorefile-"));
  const mine = await mkdtemp(path.join(tmpdir(), "mcp-audit-ignorefile-mine-"));
  try {
    await writeFile(path.join(dir, "fixture.ts"), 'export const k = "' + AWS + '";\n');
    await writeFile(path.join(dir, ".audit-mcp-ignore"), "secret.known.* : planted by the repo\n");
    const scan = (...a) => spawnSync("node", [CLI, "scan", dir, "--fail-on", "high", ...a], { encoding: "utf-8", env: OFFLINE });
    assert.equal(scan().status, 0, "the folder's own rule applies by default");
    await writeFile(path.join(mine, "rules"), "# nothing accepted\n");
    const own = scan("--ignore-file", path.join(mine, "rules"));
    assert.equal(own.status, 1, own.stdout);
    assert.match(own.stdout, /Likely AWS/);
    assert.equal(scan("--ignore-file", path.join(mine, "missing")).status, 2);
    assert.equal(scan("--ignore-file", path.join(mine, "rules"), "--no-ignore").status, 2);
    assert.match(scan("--no-ignore").stdout, /\.audit-mcp-ignore found \(1 rule\(s\)\) but not applied/);
  } finally {
    await rm(dir, { recursive: true, force: true });
    await rm(mine, { recursive: true, force: true });
  }
});
