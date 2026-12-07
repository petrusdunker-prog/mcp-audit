import type { AuditReport, Finding } from "../types.js";
import { redactReport } from "../mask.js";
import { applyIgnoreFile, noteUnappliedIgnoreFile } from "../ignore.js";
import { checkAuth } from "../checks/authCheck.js";
import { checkDependencies } from "../checks/depCheck.js";
import { checkSecrets } from "../checks/secretCheck.js";
import { checkMcpConfigs } from "../checks/mcpConfigCheck.js";
import { checkFrontendExposure } from "../checks/frontendCheck.js";
import { checkEnvFiles } from "../checks/envFileCheck.js";
import { checkGitHistory } from "../checks/historyCheck.js";
import { checkGitleaks } from "../checks/gitleaksCheck.js";
import { checkToolFlows } from "../checks/toolFlowCheck.js";
import { checkAgentPermissions } from "../checks/agentPermissionCheck.js";
import { checkSkills } from "../checks/skillCheck.js";
import { checkPackageSources } from "../checks/registryCheck.js";

export interface SourceScanOptions {
  /** Also read git history for secrets deleted from the files (slower). */
  history?: boolean;
  /** Also run gitleaks, if installed, over files and history. */
  gitleaks?: boolean;
  /** Look dependencies up on OSV.dev (network). Default true. */
  dependencies?: boolean;
  /** Apply <path>/.audit-mcp-ignore. Default true. When false, a note says one was there. */
  ignore?: boolean;
  /** Apply this ignore file instead of the one in the scanned folder. */
  ignoreFile?: string;
}

const DEPS_SKIPPED: Finding[] = [
  {
    id: "deps.skipped",
    severity: "info",
    title: "Dependency vulnerability lookup was skipped",
    detail: "Dependencies were not checked against OSV.dev for this scan (offline mode). Run again with the lookup on to cover them.",
  },
];

/** The trailing 10-hex hash that secret ids end with (sha1 of the value). */
const valueHash = (id: string) => id.match(/\.([0-9a-f]{10})$/)?.[1];

/**
 * Mode A: static scan of a local MCP server repo: auth, dependencies,
 * secrets, MCP config files, browser exposure, .env files, and optionally
 * git history and gitleaks.
 */
export async function auditSource(path: string, opts: SourceScanOptions = {}): Promise<AuditReport> {
  const [auth, deps, secrets, configs, frontend, env, toolflow, skills, agents, sources, history, gitleaks] = await Promise.all([
    checkAuth(path),
    opts.dependencies === false ? Promise.resolve(DEPS_SKIPPED) : checkDependencies(path),
    checkSecrets(path),
    checkMcpConfigs(path),
    checkFrontendExposure(path),
    checkEnvFiles(path),
    checkToolFlows(path),
    checkSkills(path),
    checkAgentPermissions(path),
    checkPackageSources(path),
    opts.history ? checkGitHistory(path) : Promise.resolve([] as Finding[]),
    opts.gitleaks ? checkGitleaks(path) : Promise.resolve([] as Finding[]),
  ]);

  // A key that's still in the files (maybe under a renamed path) is already
  // reported by the secret check; only keep history hits that aren't.
  const current = new Set(secrets.filter((f) => f.id.startsWith("secret.known.")).map((f) => valueHash(f.id)));
  const historyOnly = history.filter((f) => !f.id.startsWith("history.secret.") || !current.has(valueHash(f.id)));

  const report = redactReport({
    target: path,
    mode: "source",
    findings: [...auth, ...deps, ...secrets, ...configs, ...frontend, ...env, ...toolflow, ...skills, ...agents, ...sources, ...historyOnly, ...gitleaks],
  });
  return opts.ignore === false ? noteUnappliedIgnoreFile(report, path) : applyIgnoreFile(report, path, opts.ignoreFile);
}
