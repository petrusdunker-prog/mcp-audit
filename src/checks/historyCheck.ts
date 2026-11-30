import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import type { Finding } from "../types.js";
import { maskSecret } from "../mask.js";
import { KNOWN_FORMAT_PATTERNS, isPlaceholderMatch, TEST_PATH } from "../secretPatterns.js";

function envInt(name: string, fallback: number): number {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

interface HistoryHit {
  patternId: string;
  label: string;
  value: string;
  commit: string;
  file: string;
  date: string;
}

/**
 * Streams `git log -p` (added lines only) and runs the known-format
 * patterns over it. Bounded by a commit limit and a byte limit; hitting
 * either is reported as INCOMPLETE, never as clean.
 */
function scanGitLog(repoPath: string, maxCommits: number, maxBytes: number): Promise<{ hits: HistoryHit[]; commits: number; truncated: boolean; error?: string }> {
  return new Promise((resolve) => {
    const args = ["-C", repoPath, "log", "--all", "-p", "--no-color", "--no-ext-diff", "-U0", `--max-count=${maxCommits}`, "--format=@@COMMIT %H %cs", "--", "."];
    let child;
    try {
      child = spawn("git", args, { stdio: ["ignore", "pipe", "pipe"] });
    } catch (err) {
      resolve({ hits: [], commits: 0, truncated: false, error: String(err) });
      return;
    }
    const hits: HistoryHit[] = [];
    let commit = "";
    let date = "";
    let file = "";
    let commits = 0;
    let bytes = 0;
    let truncated = false;
    let buf = "";
    let stderr = "";

    const handleLine = (line: string) => {
      if (line.startsWith("@@COMMIT ")) {
        const [, sha, d] = line.split(" ");
        commit = sha;
        date = d ?? "";
        commits++;
        return;
      }
      if (line.startsWith("+++ ")) {
        file = line.slice(4).replace(/^b\//, "");
        return;
      }
      if (!line.startsWith("+") || line.startsWith("+++")) return;
      const added = line.slice(1);
      for (const p of KNOWN_FORMAT_PATTERNS) {
        for (const m of added.matchAll(new RegExp(p.regex.source, p.regex.flags))) {
          if (isPlaceholderMatch(p, m[0])) continue;
          if (p.validate && !p.validate(m[0])) continue;
          hits.push({ patternId: p.id, label: p.label, value: m[0], commit, file, date });
        }
      }
    };

    child.stdout.on("data", (chunk: Buffer) => {
      bytes += chunk.length;
      if (bytes > maxBytes) {
        truncated = true;
        child.kill();
        return;
      }
      buf += chunk.toString("utf-8");
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        handleLine(buf.slice(0, nl));
        buf = buf.slice(nl + 1);
      }
    });
    child.stderr.on("data", (c: Buffer) => (stderr += c.toString()));
    child.on("error", (err) => resolve({ hits, commits, truncated, error: String(err) }));
    child.on("close", (code) => {
      if (buf) handleLine(buf);
      if (code !== 0 && !truncated) resolve({ hits, commits, truncated, error: stderr.trim().slice(0, 200) || `git exited ${code}` });
      else resolve({ hits, commits, truncated: truncated || commits >= maxCommits });
    });
  });
}

/** Is the value in any file of the current checkout (HEAD), wherever it
 *  lives now? Handles renames and moves; falls back to the original path. */
async function currentlyPresent(top: string, file: string, value: string): Promise<boolean> {
  const inHead = await new Promise<boolean | undefined>((resolve) => {
    const c = spawn("git", ["-C", top, "grep", "-q", "-F", "-e", value, "HEAD", "--"], { stdio: "ignore" });
    c.on("error", () => resolve(undefined));
    c.on("close", (code) => resolve(code === 0 ? true : code === 1 ? false : undefined));
  });
  if (inHead !== undefined) return inHead;
  try {
    return (await readFile(path.join(top, file), "utf-8")).includes(value);
  } catch {
    return false;
  }
}

/**
 * Secrets in git history. The ones that matter most are keys deleted from
 * the files but still present in old commits: the normal scan can't see
 * them, yet anyone with a clone can. Keys still in the current files are
 * left to the normal secret check, so nothing is reported twice.
 */
async function gitTopLevel(repoPath: string): Promise<string | undefined> {
  return new Promise((resolve) => {
    const c = spawn("git", ["-C", repoPath, "rev-parse", "--show-toplevel"], { stdio: ["ignore", "pipe", "ignore"] });
    let out = "";
    c.stdout.on("data", (d: Buffer) => (out += d.toString()));
    c.on("error", () => resolve(undefined));
    c.on("close", (code) => resolve(code === 0 ? out.trim() : undefined));
  });
}

export async function checkGitHistory(repoPath: string): Promise<Finding[]> {
  const maxCommits = envInt("MCP_AUDIT_HISTORY_MAX_COMMITS", 2000);
  const maxBytes = envInt("MCP_AUDIT_HISTORY_MAX_BYTES", 500_000_000);
  const res = await scanGitLog(repoPath, maxCommits, maxBytes);

  if (res.error) {
    return [
      {
        id: "history.incomplete",
        severity: "medium",
        title: "Git history scan INCOMPLETE: could not read history",
        detail: `History was NOT checked, so this is not a clean result. ${/not a git repository/i.test(res.error) ? "This folder isn't a git repository." : `Reason: ${res.error}`}`,
      },
    ];
  }

  // git log paths are relative to the repository root, which may be above
  // the scanned folder.
  const top = (await gitTopLevel(repoPath)) ?? repoPath;
  const findings: Finding[] = [];
  const seen = new Set<string>();
  for (const h of res.hits) {
    const key = `${h.patternId}:${h.value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (await currentlyPresent(top, h.file, h.value)) continue;
    const hash = createHash("sha1").update(h.value).digest("hex").slice(0, 10);
    findings.push({
      id: `history.secret.${h.patternId}.${hash}`,
      severity: TEST_PATH.test(h.file) ? "medium" : "critical",
      title: `${h.label} is still in git history (deleted from ${h.file}${TEST_PATH.test(h.file) ? ", a test file: likely a fake, verify" : ""})`,
      detail: `Added in commit ${h.commit.slice(0, 8)}${h.date ? ` (${h.date})` : ""} in ${h.file} (${maskSecret(h.value)}). It's no longer in the current files, but every clone of this repository still contains it. Rotate the key: rewriting history (git filter-repo, BFG) only helps after rotation, and copies that were already cloned or forked keep it.`,
      location: { file: h.file },
    });
  }

  if (res.truncated) {
    findings.push({
      id: "history.incomplete",
      severity: "medium",
      title: `Git history scan INCOMPLETE: stopped after ${res.commits} commit(s)`,
      detail: "Older commits were NOT checked. Raise MCP_AUDIT_HISTORY_MAX_COMMITS / MCP_AUDIT_HISTORY_MAX_BYTES to scan further back.",
    });
  }
  findings.push({
    id: "history.summary",
    severity: "info",
    title: `Scanned ${res.commits} commit(s) of git history for known-format secrets`,
    detail: `${findings.filter((f) => f.id.startsWith("history.secret.")).length} secret(s) found only in history (keys still in the current files are reported by the normal secret check).`,
  });
  return findings;
}
