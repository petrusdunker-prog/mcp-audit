import { access } from "node:fs/promises";
import os from "node:os";
import type { AuditReport, Finding } from "../types.js";
import { auditMcpConfigFile, userConfigLocations } from "../checks/mcpConfigCheck.js";
import { redactReport } from "../mask.js";

/** Shows a home-relative path (~/.claude.json) so reports don't print the
 *  user's full home folder. */
function tidy(file: string): string {
  const home = os.homedir();
  return file.startsWith(home) ? "~" + file.slice(home.length).replace(/\\/g, "/") : file.replace(/\\/g, "/");
}

/**
 * Config mode: checks the MCP configuration of the AI clients installed on
 * THIS machine (Claude Code, Claude Desktop, Cursor, Windsurf, Gemini CLI,
 * Codex, VS Code), or the files given, for credentials stored as plain text.
 * Read-only: nothing is changed, and found values are always masked.
 */
export async function auditConfigs(files?: string[]): Promise<AuditReport> {
  const candidates = files && files.length > 0 ? files : userConfigLocations();
  const present: string[] = [];
  for (const f of candidates) {
    try {
      await access(f);
      present.push(f);
    } catch {
      /* not installed */
    }
  }

  const findings: Finding[] = [];
  for (const f of present) findings.push(...(await auditMcpConfigFile(f, tidy(f))));

  findings.push({
    id: "mcpconfig.summary",
    severity: "info",
    title: `Checked ${present.length} MCP config file(s) for hardcoded credentials`,
    detail:
      present.length === 0
        ? "No MCP client config files were found in the usual places, so nothing was checked."
        : `Checked: ${present.map(tidy).join(", ")}.`,
  });

  return redactReport({ target: files && files.length > 0 ? files.map(tidy).join(", ") : "this machine's AI clients", mode: "config", findings });
}
