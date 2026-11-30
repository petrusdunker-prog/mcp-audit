// Phase 13.5 step 3: .audit-mcp-ignore. Accepting a finding must need a
// reason, must expire when asked to, and must never hide silently.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync, execFileSync } from "node:child_process";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseIgnore, applyIgnore } from "../dist/ignore.js";

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const AWS = "AKIA" + "Q3EGRTYH5VZKLMNP";
const OFFLINE = { ...process.env, MCP_AUDIT_OSV_URL: "http://127.0.0.1:1/x", MCP_AUDIT_OSV_TIMEOUT_MS: "100" };
const f = (id, severity = "high") => ({ id, severity, title: id, detail: "" });

test("ignore: rules need a reason; expired rules stop working; ignore.* can't be hidden", () => {
  const p = parseIgnore(
    ["# accepted", "secret.known.* : fake keys in fixtures", "toolflow.ssrf.*", "net.* : behind a VPN until 2020-01-01", "ignore.* : hide warnings", "deps.* : upgrade pending until 2999-01-01"].join("\n"),
    ".audit-mcp-ignore",
    "2026-11-30"
  );
  assert.deepEqual(p.rules.map((r) => r.pattern), ["secret.known.*", "deps.*"]);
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
