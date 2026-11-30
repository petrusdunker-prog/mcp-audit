import { readFile } from "node:fs/promises";
import path from "node:path";
import type { Finding, Severity } from "../types.js";
import { worseSeverity } from "../severity.js";
import { lineOf } from "../lineOf.js";

interface DependencyRef {
  name: string;
  version: string;
  /** "lockfile" = exact resolved version (trustworthy); "declared" = parsed
   *  from package.json's semver range, which may not match what's actually
   *  installed. */
  source: "lockfile" | "declared";
}

interface OsvVuln {
  id: string;
  summary?: string;
  aliases?: string[];
  database_specific?: { severity?: string };
}

const OSV_ENDPOINT = "https://api.osv.dev/v1/query";
const CONCURRENCY = 5;
const DEFAULT_TIMEOUT_MS = 10_000;

async function readJson(filePath: string): Promise<any | null> {
  try {
    return JSON.parse(await readFile(filePath, "utf-8"));
  } catch {
    return null;
  }
}

/**
 * Resolve declared npm dependencies to a best-available version: an exact
 * resolved version from package-lock.json when present, otherwise a
 * best-effort strip of the semver range operator from package.json (noted
 * as less reliable in the finding).
 */
async function readText(filePath: string): Promise<string> {
  try {
    return await readFile(filePath, "utf-8");
  } catch {
    return "";
  }
}

async function resolveDependencies(repoPath: string): Promise<DependencyRef[]> {
  const pkg = await readJson(path.join(repoPath, "package.json"));
  if (!pkg) return [];

  const declared: Record<string, string> = {
    ...(pkg.dependencies ?? {}),
    ...(pkg.devDependencies ?? {}),
  };

  const lockVersions: Record<string, string> = {};
  const lock = await readJson(path.join(repoPath, "package-lock.json"));
  if (lock?.packages) {
    // npm lockfile v2/v3: keys are "node_modules/<name>" (top-level only, for v1 simplicity)
    for (const [key, value] of Object.entries<any>(lock.packages)) {
      if (!key.startsWith("node_modules/")) continue;
      const name = key.slice("node_modules/".length);
      if (name.includes("/node_modules/")) continue;
      if (value?.version) lockVersions[name] = value.version;
    }
  } else if (lock?.dependencies) {
    // npm lockfile v1
    for (const [name, value] of Object.entries<any>(lock.dependencies)) {
      if (value?.version) lockVersions[name] = value.version;
    }
  }

  const refs: DependencyRef[] = [];
  for (const [name, range] of Object.entries(declared)) {
    const exact = lockVersions[name];
    if (exact) {
      refs.push({ name, version: exact, source: "lockfile" });
      continue;
    }
    const guess = String(range).replace(/^[\^~>=<\s]+/, "").trim();
    if (/^\d+\.\d+\.\d+/.test(guess)) {
      refs.push({ name, version: guess, source: "declared" });
    }
    // else: unresolvable range ("workspace:*", "latest", a git URL, ...) — skip, OSV needs a concrete version.
  }
  return refs;
}

type OsvResult = { ok: true; vulns: OsvVuln[] } | { ok: false; reason: string };

/** Overridable for tests and for mirrors; defaults to the public OSV API. */
function osvEndpoint(): string {
  return process.env.MCP_AUDIT_OSV_URL || OSV_ENDPOINT;
}

function osvTimeoutMs(): number {
  const n = Number(process.env.MCP_AUDIT_OSV_TIMEOUT_MS);
  return Number.isFinite(n) && n > 0 ? n : DEFAULT_TIMEOUT_MS;
}

/**
 * Never collapses a failure into "no vulnerabilities": an outage, a non-2xx,
 * a timeout, or a malformed body all come back as { ok: false } so the
 * caller can report the scan as incomplete instead of clean.
 */
async function queryOsv(name: string, version: string): Promise<OsvResult> {
  try {
    const res = await fetch(osvEndpoint(), {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ package: { name, ecosystem: "npm" }, version }),
      signal: AbortSignal.timeout(osvTimeoutMs()),
    });
    if (!res.ok) return { ok: false, reason: `HTTP ${res.status}` };
    const data = (await res.json()) as unknown;
    if (!data || typeof data !== "object") return { ok: false, reason: "malformed response" };
    const vulns = (data as { vulns?: unknown }).vulns;
    if (vulns === undefined) return { ok: true, vulns: [] };
    if (!Array.isArray(vulns)) return { ok: false, reason: "malformed response" };
    return { ok: true, vulns: vulns as OsvVuln[] };
  } catch (err) {
    const e = err as { name?: string; message?: string };
    if (e?.name === "TimeoutError" || e?.name === "AbortError") return { ok: false, reason: "timed out" };
    return { ok: false, reason: (e?.message ?? String(err)).slice(0, 120) };
  }
}

async function mapWithConcurrency<T, R>(
  items: T[],
  limit: number,
  fn: (item: T) => Promise<R>
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  async function worker(): Promise<void> {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i]);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

function mapOsvSeverity(vuln: OsvVuln): Severity {
  switch (vuln.database_specific?.severity?.toUpperCase()) {
    case "CRITICAL":
      return "critical";
    case "HIGH":
      return "high";
    case "MODERATE":
    case "MEDIUM":
      return "medium";
    case "LOW":
      return "low";
    default:
      // OSV doesn't always carry a severity rating — default to medium
      // rather than silently treating "unrated" as "low risk".
      return "medium";
  }
}

/**
 * Checks npm dependencies (package.json + package-lock.json when present)
 * against OSV.dev for known vulnerabilities. Other ecosystems (pip, etc.)
 * are not covered yet.
 */
export async function checkDependencies(repoPath: string): Promise<Finding[]> {
  const deps = await resolveDependencies(repoPath);
  if (deps.length === 0) {
    return [
      {
        id: "deps.no-package-json",
        severity: "info",
        title: "No npm dependencies found to check",
        detail: `No readable package.json with dependencies under ${repoPath}. This check only covers npm for now.`,
      },
    ];
  }

  const results = await mapWithConcurrency(deps, CONCURRENCY, async (dep) => ({
    dep,
    result: await queryOsv(dep.name, dep.version),
  }));

  const pkgText = await readText(path.join(repoPath, "package.json"));
  const depLine = (name: string): number | undefined => {
    const i = pkgText.indexOf(`"${name}"`);
    return i >= 0 ? lineOf(pkgText, i) : undefined;
  };
  const findings: Finding[] = [];
  let vulnerableCount = 0;
  let inferredVersionCount = 0;
  const failed: { dep: DependencyRef; reason: string }[] = [];

  for (const { dep, result } of results) {
    if (dep.source === "declared") inferredVersionCount++;
    if (!result.ok) {
      failed.push({ dep, reason: result.reason });
      continue;
    }
    const vulns = result.vulns;
    if (vulns.length === 0) continue;
    vulnerableCount++;

    const worst = vulns.reduce<Severity>((acc, v) => worseSeverity(acc, mapOsvSeverity(v)), "info");
    const examples = vulns
      .slice(0, 3)
      .map((v) => `${v.aliases?.[0] ?? v.id}${v.summary ? `: ${v.summary}` : ""}`)
      .join(" | ");

    findings.push({
      id: `deps.vuln.${dep.name}`,
      severity: worst,
      title: `${dep.name}@${dep.version} — ${vulns.length} known vulnerabilit${vulns.length === 1 ? "y" : "ies"}`,
      detail:
        examples +
        (dep.source === "declared"
          ? " [version inferred from package.json's range, not a lockfile — verify the actually-installed version]"
          : ""),
      location: { file: "package.json", line: depLine(dep.name) },
    });
  }

  const checkedCount = deps.length - failed.length;

  if (failed.length > 0) {
    // Medium, not info: an unchecked dependency must never read as a clean
    // one, and a CI job using --fail-on medium should fail closed on it.
    const reasons = [...new Set(failed.map((f) => f.reason))].slice(0, 3).join("; ");
    const names = failed.slice(0, 5).map((f) => f.dep.name).join(", ");
    findings.push({
      id: "deps.incomplete",
      severity: "medium",
      title: `Dependency check INCOMPLETE: ${failed.length} of ${deps.length} could not be checked`,
      detail: `OSV.dev could not be queried for ${names}${failed.length > 5 ? ", ..." : ""} (${reasons}). These are NOT confirmed safe. Re-run when the network/OSV is reachable.`,
      location: { file: "package.json" },
    });
  }

  findings.push({
    id: "deps.summary",
    severity: "info",
    title: `Checked ${checkedCount} of ${deps.length} npm dependenc${deps.length === 1 ? "y" : "ies"} against OSV.dev`,
    detail: `${vulnerableCount} had known vulnerabilities.${
      inferredVersionCount > 0
        ? ` ${inferredVersionCount} version(s) were inferred from package.json (no lockfile match) — less reliable.`
        : ""
    }`,
  });

  return findings;
}
