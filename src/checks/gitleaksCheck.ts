import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import type { Finding } from "../types.js";

const run = promisify(execFile);

interface GitleaksResult {
  RuleID?: string;
  Description?: string;
  File?: string;
  StartLine?: number;
  Commit?: string;
  Date?: string;
}

/** gitleaks' catch-all rule is much noisier than its provider rules. */
const NOISY_RULES = new Set(["generic-api-key"]);

/**
 * Optional: runs gitleaks (if installed) over the repository and its git
 * history, with --redact so it never outputs secret values, and merges its
 * results. gitleaks knows 150+ formats; mcp-audit's own patterns cover the
 * ones that matter most for MCP servers and AI apps without needing it.
 */
export async function checkGitleaks(repoPath: string): Promise<Finding[]> {
  const bin = process.env.MCP_AUDIT_GITLEAKS || "gitleaks";
  try {
    await run(bin, ["version"], { timeout: 10_000 });
  } catch {
    return [
      {
        id: "gitleaks.incomplete",
        severity: "medium",
        title: "gitleaks scan INCOMPLETE: gitleaks is not installed",
        detail: "--gitleaks was requested but no gitleaks binary was found, so its 150+ extra formats were NOT checked. Install it (https://github.com/gitleaks/gitleaks#installing) or set MCP_AUDIT_GITLEAKS to its path. mcp-audit's built-in --history scan still works without it.",
      },
    ];
  }

  const dir = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-gitleaks-"));
  const report = path.join(dir, "report.json");
  try {
    const common = ["--report-format", "json", "--report-path", report, "--redact", "--no-banner", "--exit-code", "0"];
    try {
      // gitleaks >= 8.19
      await run(bin, ["git", repoPath, ...common], { timeout: 600_000, maxBuffer: 50_000_000 });
    } catch {
      // older gitleaks
      await run(bin, ["detect", "--source", repoPath, ...common], { timeout: 600_000, maxBuffer: 50_000_000 });
    }
    const results = JSON.parse(await readFile(report, "utf-8")) as GitleaksResult[];
    const findings: Finding[] = results.map((r) => {
      const rule = r.RuleID ?? "unknown";
      const file = (r.File ?? "").replace(/\\/g, "/");
      return {
        id: `gitleaks.${rule}.${file}.${(r.Commit ?? "").slice(0, 8)}.${r.StartLine ?? 0}`,
        severity: NOISY_RULES.has(rule) ? "medium" : "high",
        title: `gitleaks: ${r.Description ?? rule} in ${file}${r.Commit ? ` (commit ${r.Commit.slice(0, 8)})` : ""}`,
        detail: `gitleaks rule "${rule}" matched${r.Date ? ` in a commit from ${r.Date.slice(0, 10)}` : ""}. The value is redacted. If it's real, rotate it; if the file was deleted, the key is still in git history.`,
        location: file ? { file, line: r.StartLine } : undefined,
      };
    });
    findings.push({
      id: "gitleaks.summary",
      severity: "info",
      title: `gitleaks found ${results.length} match(es) in files and git history`,
      detail: "Run with --redact, so no secret values were read into this report.",
    });
    return findings;
  } catch (err) {
    return [
      {
        id: "gitleaks.incomplete",
        severity: "medium",
        title: "gitleaks scan INCOMPLETE: gitleaks failed",
        detail: `Its results were NOT included. ${String(err instanceof Error ? err.message : err).slice(0, 200)}`,
      },
    ];
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
