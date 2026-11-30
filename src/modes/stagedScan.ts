import { execFile, spawn } from "node:child_process";
import path from "node:path";
import type { AuditReport, Finding } from "../types.js";
import { isSecretScanFile, scanTextForSecrets } from "../checks/secretCheck.js";
import { redactReport } from "../mask.js";
import { applyIgnoreFile } from "../ignore.js";

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const ENV_FILE = /^\.env(\..+)?$/;
const ENV_TEMPLATE = /^\.env\.(example|sample|template|dist|defaults|schema|tpl|example\..+|sample\..+)$/i;

function git(cwd: string, args: string[], maxBuffer = 32 * 1024 * 1024): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    execFile("git", args, { cwd, encoding: "buffer", maxBuffer, windowsHide: true }, (err, stdout) => {
      if (err) reject(err);
      else resolve(stdout);
    });
  });
}

/** Runs a `git cat-file --batch...` process, feeding it `input`. */
function gitBatch(cwd: string, mode: "--batch" | "--batch-check", input: string): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const p = spawn("git", ["cat-file", mode], { cwd, windowsHide: true });
    const chunks: Buffer[] = [];
    p.stdout.on("data", (c: Buffer) => chunks.push(c));
    p.on("error", reject);
    p.on("close", (code) => (code === 0 ? resolve(Buffer.concat(chunks)) : reject(new Error(`git cat-file exited ${code}`))));
    p.stdin.end(input);
  });
}

/**
 * Staged blob contents for `names`, read with two git processes in total
 * (one per file took over 3 minutes for a 5,000-file first commit on Windows).
 */
async function readStaged(top: string, names: string[]): Promise<{ texts: Map<string, Buffer>; skipped: string[] }> {
  const want = new Set(names);
  const ids = new Map<string, string>();
  // "<mode> <sha> <stage>\t<path>\0"
  for (const entry of (await git(top, ["ls-files", "--stage", "-z"])).toString("utf-8").split("\0")) {
    const tab = entry.indexOf("\t");
    if (tab < 0) continue;
    const file = entry.slice(tab + 1);
    const [mode, sha] = entry.slice(0, tab).split(" ");
    if (want.has(file) && mode !== "160000") ids.set(file, sha);
  }
  const skipped = names.filter((n) => !ids.has(n));

  // Sizes first, so big files are never loaded.
  const shas = [...ids.values()];
  const sizes = new Map<string, number>();
  if (shas.length > 0) {
    for (const line of (await gitBatch(top, "--batch-check", shas.join("\n") + "\n")).toString("utf-8").split("\n")) {
      const [sha, type, size] = line.split(" ");
      if (type === "blob") sizes.set(sha, Number(size));
    }
  }
  const small = [...ids.entries()].filter(([file, sha]) => {
    const ok = (sizes.get(sha) ?? Infinity) <= MAX_FILE_BYTES;
    if (!ok) skipped.push(file);
    return ok;
  });

  const texts = new Map<string, Buffer>();
  if (small.length > 0) {
    const out = await gitBatch(top, "--batch", small.map(([, sha]) => sha).join("\n") + "\n");
    // "<sha> blob <size>\n<content>\n" per object, in request order.
    let pos = 0;
    for (const [file] of small) {
      const nl = out.indexOf(0x0a, pos);
      if (nl < 0) break;
      const size = Number(out.subarray(pos, nl).toString("utf-8").split(" ")[2]);
      texts.set(file, out.subarray(nl + 1, nl + 1 + size));
      pos = nl + 1 + size + 1;
    }
  }
  return { texts, skipped };
}

/**
 * Pre-commit mode: scans what is about to be committed, i.e. the STAGED
 * version of each added/changed file (not the working copy, which may
 * differ), for secrets and for .env files. Offline and fast: no dependency
 * lookups and no code-flow analysis.
 */
export async function auditStaged(cwd: string = process.cwd(), opts: { ignore?: boolean } = {}): Promise<AuditReport> {
  let top: string;
  try {
    top = (await git(cwd, ["rev-parse", "--show-toplevel"])).toString("utf-8").trim();
  } catch {
    throw new Error("Not inside a git repository, so there is nothing staged to check.");
  }

  const names = (await git(top, ["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"]))
    .toString("utf-8")
    .split("\0")
    .filter(Boolean);

  const findings: Finding[] = [];
  let scanned = 0;
  const { texts, skipped } = await readStaged(
    top,
    names.filter((n) => isSecretScanFile(path.posix.basename(n)))
  );

  for (const rel of names) {
    const base = path.posix.basename(rel);
    if (ENV_FILE.test(base) && !ENV_TEMPLATE.test(base)) {
      findings.push({
        id: `staged.env-file.${rel}`,
        severity: "high",
        confidence: "high",
        title: `${rel} is about to be committed`,
        detail:
          ".env files hold keys and passwords for one machine and shouldn't be in git, where every clone and fork keeps them forever. " +
          `Unstage it (git restore --staged ${rel}), add .env* to .gitignore, and commit a .env.example with empty values instead.`,
        location: { file: rel },
      });
    }
    if (!isSecretScanFile(base)) continue;

    const blob = texts.get(rel);
    if (!blob) continue; // already listed as skipped
    if (blob.includes(0)) {
      skipped.push(rel);
      continue;
    }
    scanned++;
    findings.push(...scanTextForSecrets(blob.toString("utf-8"), rel).findings);
  }

  if (skipped.length > 0) {
    findings.push({
      id: "staged.skipped",
      severity: "info",
      title: `${skipped.length} staged file(s) not checked (binary, over 2 MB, or unreadable)`,
      detail: `Skipped: ${skipped.slice(0, 10).join(", ")}${skipped.length > 10 ? ", ..." : ""}.`,
    });
  }
  findings.push({
    id: "staged.summary",
    severity: "info",
    title: `Checked ${scanned} staged file(s) for secrets`,
    detail: `${names.length} file(s) staged. Only the staged content was read.`,
  });

  const report = redactReport({ target: "staged changes", mode: "source", findings });
  return opts.ignore === false ? report : applyIgnoreFile(report, top);
}
