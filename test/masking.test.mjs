// Phase 11 step 1: the scanner must never repeat a secret it found. Reports
// end up in CI logs and GitHub's code-scanning UI, so printing the value
// would spread the very leak it's reporting.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { redactReport, maskSecret } from "../dist/mask.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(__dirname, "..", "dist", "cli.js");
const OFFLINE = { ...process.env, MCP_AUDIT_OSV_URL: "http://127.0.0.1:1/x", MCP_AUDIT_OSV_TIMEOUT_MS: "100" };

// Built at runtime so no real-shaped secret is ever committed.
const AWS = "AKIA" + "Q3EGRTYH5VZKLMNP";
const GENERIC = "s3cr3t-" + "Zq8vW2nLx9TbR4";
const SECRETS = [AWS, GENERIC, GENERIC.slice(4, 16), AWS.slice(4)];

let dir;
before(async () => {
  dir = await mkdtemp(path.join(tmpdir(), "mcp-audit-mask-"));
  await writeFile(path.join(dir, "config.ts"), `export const aws = "${AWS}";\nexport const apiKey = "${GENERIC}";\n`);
});
after(async () => { await rm(dir, { recursive: true, force: true }); });

function run(args) {
  try {
    return execFileSync("node", [CLI, ...args], { encoding: "utf-8", env: OFFLINE, stdio: "pipe" });
  } catch (err) {
    return (err.stdout ?? "") + (err.stderr ?? "");
  }
}

function assertNoSecret(output, where) {
  for (const s of SECRETS) assert.ok(!output.includes(s), `${where} leaked secret fragment "${s.slice(0, 4)}…"`);
}

for (const format of ["text", "json", "sarif"]) {
  test(`masking: --format ${format} never contains the secret values`, () => {
    const out = run(["scan", dir, "--format", format]);
    assert.match(out, /AWS Access Key ID/, "the leak must still be reported");
    assert.match(out, /AKIA… \(20 chars\)/, "with a masked preview");
    assertNoSecret(out, format);
  });
}

test("masking: a saved baseline file never contains the secret values", async () => {
  const base = path.join(dir, "..", `mask-baseline-${process.pid}.json`);
  try {
    run(["scan", dir, "--write-baseline", base]);
    assertNoSecret(await readFile(base, "utf-8"), "baseline file");
  } finally {
    await rm(base, { force: true });
  }
});

test("masking: the safety net masks a key that shows up anywhere, e.g. a live tool description", () => {
  const r = redactReport({
    target: "x",
    mode: "live",
    findings: [{ id: "live.tool.leaky", severity: "info", title: "Tool: leaky", detail: `Uses key ${AWS} to call AWS` }],
  });
  assert.ok(!r.findings[0].detail.includes(AWS));
  assert.match(r.findings[0].detail, /Uses key AKIA… \(20 chars\) to call AWS/);
});

test("masking: short values show only their length", () => {
  assert.equal(maskSecret("hunter22"), "•••• (8 chars)");
});
