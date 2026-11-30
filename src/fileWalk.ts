import { readdir, stat } from "node:fs/promises";
import path from "node:path";
import type { Finding } from "./types.js";
import { toRelPosix } from "./relPath.js";

export const IGNORED_DIRS = new Set(["node_modules", "dist", "build", ".git", "coverage"]);

export interface WalkLimits {
  maxFiles: number;
  maxFileBytes: number;
  maxTotalBytes: number;
  maxDepth: number;
}

function envInt(name: string, fallback: number): number {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

/** Read at call time so tests (and unusual repos) can override via env. */
export function defaultLimits(): WalkLimits {
  return {
    maxFiles: envInt("MCP_AUDIT_MAX_FILES", 20_000),
    maxFileBytes: envInt("MCP_AUDIT_MAX_FILE_BYTES", 1_000_000),
    maxTotalBytes: envInt("MCP_AUDIT_MAX_TOTAL_BYTES", 200_000_000),
    maxDepth: envInt("MCP_AUDIT_MAX_DEPTH", 40),
  };
}

export interface WalkResult {
  files: string[];
  /** Files that matched but were over maxFileBytes, so never read. */
  tooLarge: string[];
  /** Why the walk stopped early, if it did. Files past this point were never seen. */
  truncated?: "max-files" | "max-total-bytes";
  /** Directories skipped for being deeper than maxDepth. */
  tooDeep: number;
  limits: WalkLimits;
}

/**
 * Bounded, deterministic repo walk. Never follows symlinks (Dirent from
 * readdir reports a symlink as neither file nor directory), so a link loop
 * or a link out of the repo can't make it wander. Every limit that drops a
 * file is recorded so callers can say "incomplete" instead of "clean".
 */
export async function walkRepo(
  root: string,
  accept: (name: string) => boolean,
  limits: WalkLimits = defaultLimits(),
  ignoredDirs: Set<string> = IGNORED_DIRS
): Promise<WalkResult> {
  const result: WalkResult = { files: [], tooLarge: [], tooDeep: 0, limits };
  let totalBytes = 0;
  const stack: { dir: string; depth: number }[] = [{ dir: root, depth: 0 }];

  while (stack.length > 0) {
    const { dir, depth } = stack.pop()!;
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    const subdirs: string[] = [];
    for (const entry of entries) {
      if (ignoredDirs.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (depth + 1 > limits.maxDepth) result.tooDeep++;
        else subdirs.push(full);
        continue;
      }
      if (!entry.isFile() || !accept(entry.name)) continue;

      if (result.files.length >= limits.maxFiles) {
        result.truncated = "max-files";
        return result;
      }
      let size: number;
      try {
        size = (await stat(full)).size;
      } catch {
        continue;
      }
      if (size > limits.maxFileBytes) {
        result.tooLarge.push(full);
        continue;
      }
      if (totalBytes + size > limits.maxTotalBytes) {
        result.truncated = "max-total-bytes";
        return result;
      }
      totalBytes += size;
      result.files.push(full);
    }
    // Reverse so the stack pops subdirectories in alphabetical order.
    for (let i = subdirs.length - 1; i >= 0; i--) stack.push({ dir: subdirs[i], depth: depth + 1 });
  }
  return result;
}

/** Findings that make an incomplete walk visible. Empty when nothing was dropped. */
export function walkLimitFindings(prefix: string, label: string, root: string, walk: WalkResult): Finding[] {
  const findings: Finding[] = [];
  if (walk.truncated) {
    const why =
      walk.truncated === "max-files"
        ? `the ${walk.limits.maxFiles}-file limit (MCP_AUDIT_MAX_FILES)`
        : `the ${Math.round(walk.limits.maxTotalBytes / 1e6)} MB total limit (MCP_AUDIT_MAX_TOTAL_BYTES)`;
    findings.push({
      id: `${prefix}.incomplete`,
      severity: "medium",
      title: `${label} INCOMPLETE: stopped at ${why}`,
      detail: `Only ${walk.files.length} file(s) were checked. Files after that point were never read, so they are NOT confirmed clean. Raise the limit or scan a narrower folder.`,
    });
  }
  if (walk.tooLarge.length > 0) {
    const names = walk.tooLarge.slice(0, 5).map((f) => toRelPosix(root, f)).join(", ");
    findings.push({
      id: `${prefix}.large-files-skipped`,
      severity: "low",
      title: `${label}: ${walk.tooLarge.length} file(s) over ${Math.round(walk.limits.maxFileBytes / 1e3)} KB were not read`,
      detail: `Skipped: ${names}${walk.tooLarge.length > 5 ? ", ..." : ""}. Large files are often generated or minified, but they can still hold secrets. Raise MCP_AUDIT_MAX_FILE_BYTES to include them.`,
    });
  }
  if (walk.tooDeep > 0) {
    findings.push({
      id: `${prefix}.too-deep`,
      severity: "low",
      title: `${label}: ${walk.tooDeep} folder(s) nested deeper than ${walk.limits.maxDepth} levels were not read`,
      detail: "Raise MCP_AUDIT_MAX_DEPTH to include them.",
    });
  }
  return findings;
}
