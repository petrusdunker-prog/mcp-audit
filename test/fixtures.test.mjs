// Codifies the manual fixture checks run by hand during development into a
// real regression suite. Run with `npm test` (builds first, then runs this
// against dist/). Requires network access for the dependency-check tests
// (they hit OSV.dev for real).
import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { auditSource, auditLive } from "../dist/index.js";
import { auditProbe } from "../dist/modes/probe.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixture = (name) => path.join(__dirname, "..", "test-fixtures", name);

function severities(report) {
  return report.findings.map((f) => f.severity);
}

test("auth: stdio-only is info-only (not applicable, not a false positive)", async () => {
  const report = await auditSource(fixture("stdio-only"));
  assert.ok(severities(report).every((s) => s === "info"));
});

test("auth: HTTP with no auth or restriction pattern is flagged high", async () => {
  const report = await auditSource(fixture("http-no-auth"));
  assert.ok(severities(report).includes("high"));
});

test("auth: HTTP with a real auth pattern is not flagged high", async () => {
  const report = await auditSource(fixture("http-with-auth"));
  assert.ok(!severities(report).includes("high"));
});

test("deps: a pinned known-vulnerable package is caught", async () => {
  const report = await auditSource(fixture("vulnerable-deps"));
  assert.ok(report.findings.some((f) => f.id === "deps.vuln.lodash"));
});

test("deps: a clean pinned package produces no vuln finding", async () => {
  const report = await auditSource(fixture("clean-deps"));
  assert.ok(!report.findings.some((f) => f.id.startsWith("deps.vuln.")));
});

test("secrets: a known-format credential is flagged critical", async () => {
  const report = await auditSource(fixture("secret-known"));
  const criticals = report.findings.filter((f) => f.severity === "critical");
  // AWS and the private key stay critical. The GitHub token (ghp_000...)
  // is obviously synthetic and now treated as a placeholder. Private keys
  // are exempt from that rule (real ones contain AAAA runs), see the
  // OpenSSH regression below.
  assert.equal(criticals.length, 2, criticals.map((f) => f.title).join(", "));
  assert.ok(criticals.some((f) => /AWS Access Key ID/.test(f.title)));
  assert.ok(criticals.some((f) => /Private key block/.test(f.title)));
  assert.ok(!criticals.some((f) => /GitHub token/.test(f.title)));
});

test("secrets: known-format placeholders/examples are NOT flagged (regression for the AgentValet false positives)", async () => {
  const report = await auditSource(fixture("secret-known-placeholder"));
  const secretFindings = report.findings.filter((f) => f.id.startsWith("secret.") && f.id !== "secret.summary");
  assert.equal(
    secretFindings.length,
    0,
    `expected zero secret findings on pure placeholders/examples, got: ${secretFindings.map((f) => f.title).join(", ")}`
  );
});

test("secrets: a generic credential-sounding literal is flagged medium, not critical", async () => {
  const report = await auditSource(fixture("secret-generic"));
  assert.ok(severities(report).includes("medium"));
  assert.ok(!severities(report).includes("critical"));
});

test("secrets: env-var-only config has no secret findings above info", async () => {
  const report = await auditSource(fixture("secret-clean"));
  const secretFindings = report.findings.filter((f) => f.id.startsWith("secret.") && f.id !== "secret.summary");
  assert.equal(secretFindings.length, 0);
});

test("permissions (live): a narrow name with a mutating description is flagged", async () => {
  const report = await auditLive({
    command: "npx",
    args: ["tsx", fixture("live-permission-mismatch/server.ts")],
  });
  assert.ok(report.findings.some((f) => f.id === "perm.scope-mismatch.get_user_profile"));
  assert.ok(!report.findings.some((f) => f.id === "perm.scope-mismatch.get_status"));
});

test("prompt injection (live): fake role marker, override language, and hidden Unicode are each flagged; a benign tool is not", async () => {
  const report = await auditLive({
    command: "npx",
    args: ["tsx", fixture("live-prompt-injection/server.ts")],
  });
  assert.ok(report.findings.some((f) => f.id === "injection.role-marker.get_summary"), "fake role marker not caught");
  assert.ok(
    report.findings.some((f) => f.id === "injection.override-language.get_summary"),
    "override language not caught on get_summary"
  );
  assert.ok(
    report.findings.some((f) => f.id === "injection.override-language.get_notes"),
    "override language not caught on get_notes"
  );
  assert.ok(
    report.findings.some((f) => f.id === "injection.hidden-unicode.get_status"),
    "hidden Unicode not caught"
  );
  assert.ok(
    !report.findings.some((f) => f.id.startsWith("injection.") && f.id.endsWith(".get_weather")),
    "benign tool should not be flagged"
  );
});

test(
  "dynamic probe: well-validated tool is clean, weak validation and a hang are both caught, unsafe tools are never called",
  async () => {
    const trapLog = fixture("live-dynamic-probe/trap.log");
    rmSync(trapLog, { force: true });
    const report = await auditProbe({
      command: "npx",
      args: ["tsx", fixture("live-dynamic-probe/server.ts")],
    });
    const trapped = existsSync(trapLog) ? readFileSync(trapLog, "utf-8").trim() : "";
    rmSync(trapLog, { force: true });

    assert.equal(trapped, "", `the probe called tools it must never call: ${trapped}`);
    assert.ok(
      !report.findings.some((f) => f.id.includes(".get_user.")),
      "the well-validated tool should produce no findings"
    );
    assert.ok(
      report.findings.some((f) => f.id.startsWith("probe.input-validation.get_item.")),
      "weak validation on get_item should be caught"
    );
    assert.ok(
      report.findings.some((f) => f.id.startsWith("probe.slow.get_slow.") && f.severity === "medium"),
      "a tool that times out should be reported as slow (medium), not as a crash"
    );
    assert.ok(!report.findings.some((f) => f.id.startsWith("probe.crash.")), "nothing actually crashed");
    const scope = report.findings.find((f) => f.id === "probe.scope");
    for (const [name, why] of [
      ["delete_everything", /doesn't look read-only/],
      ["get_invoice", /changing, sending or spending/],
      ["get_settings", /destructive/],
      ["purge_cache", /doesn't look read-only/],
    ]) {
      assert.ok(scope.detail.includes(`${name} (`), `${name} should be listed as skipped`);
      assert.match(scope.detail, why);
    }
    const burst = report.findings.find((f) => f.id === "probe.rate-limit");
    assert.ok(burst && /required fields missing/.test(burst.detail), "burst should only send rejected input");
  }
);

test("dynamic probe: --allow-writes lets skipped tools be called (explicit consent)", async () => {
  const trapLog = fixture("live-dynamic-probe/trap.log");
  rmSync(trapLog, { force: true });
  const report = await auditProbe({
    command: "npx",
    args: ["tsx", fixture("live-dynamic-probe/server.ts")],
    allowWrites: true,
  });
  const trapped = existsSync(trapLog) ? readFileSync(trapLog, "utf-8") : "";
  rmSync(trapLog, { force: true });
  assert.match(report.findings.find((f) => f.id === "probe.scope").title, /--allow-writes/);
  assert.match(trapped, /get_invoice/, "with consent, get_invoice should actually be called");
});

test("dynamic probe: a real crash is HIGH and the probe stops and says so", async () => {
  const report = await auditProbe({
    command: "npx",
    args: ["tsx", fixture("live-probe-crash/server.ts")],
  });
  assert.ok(report.findings.some((f) => f.id.startsWith("probe.crash.get_aaa_crash.") && f.severity === "high"));
  assert.ok(report.findings.some((f) => f.id === "probe.stopped-after-crash" && f.severity === "medium"));
  assert.ok(!report.findings.some((f) => f.id.includes("get_bbb_after")), "no bogus findings after the crash");
});

test("dynamic probe: a command that can't start -> INCOMPLETE, no crash of the CLI", async () => {
  const report = await auditProbe({ command: "definitely-not-a-real-command-xyz" });
  assert.ok(report.findings.some((f) => f.id === "probe.connect-failed" && f.severity === "medium"));
});

test("secrets: a real-looking OpenSSH private key with long AAAA runs is STILL critical", async () => {
  // Real OpenSSH/DER keys contain runs of "A" (base64 of zero bytes). The
  // synthetic-run placeholder rule must never apply to private keys.
  const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
  const os = await import("node:os");
  const dir = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-ssh-"));
  try {
    const body = ["b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW", "QyNTUxOQAAACBq8vW2nLx9TbR4mK7pYc3HdJZq8vW2nLx9TbR4mK7pYcAAAAJgx2Fk7sdhZ", "OwAAAAtzc2gtZWQyNTUxOQAAACBq8vW2nLx9TbR4mK7pYc3HdJZq8vW2nLx9TbR4mK7pYc"].join("\n");
    await writeFile(path.join(dir, "deploy_key.ts"), "export const k = `-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" + body + "\n-----END OPENSSH PRIVATE KEY-----`;\n");
    const report = await auditSource(dir);
    assert.ok(report.findings.some((f) => f.id.startsWith("secret.known.private-key-block.") && f.severity === "critical"));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
