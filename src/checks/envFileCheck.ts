import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import type { Finding } from "../types.js";
import { walkRepo } from "../fileWalk.js";
import { toRelPosix } from "../relPath.js";

const run = promisify(execFile);

const ENV_FILE = /^\.env(\..+)?$/;
// Meant to be committed: they document variables, without real values.
const TEMPLATE = /^\.env\.(example|sample|template|dist|defaults|schema|tpl|example\..+|sample\..+)$/i;

/** Number of NAME=value lines with a non-empty value. */
async function assignedValues(file: string): Promise<number> {
  try {
    const text = await readFile(file, "utf-8");
    return text.split(/\r?\n/).filter((l) => /^\s*(export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S/.test(l)).length;
  } catch {
    return 0;
  }
}

async function git(repoPath: string, args: string[]): Promise<string | undefined> {
  try {
    const { stdout } = await run("git", ["-C", repoPath, ...args], { timeout: 15_000, maxBuffer: 10_000_000 });
    return stdout;
  } catch {
    return undefined;
  }
}

/** Without git: does .gitignore have a rule that covers this file name? */
async function gitignoreCovers(repoPath: string, name: string): Promise<boolean> {
  let text = "";
  try {
    text = await readFile(path.join(repoPath, ".gitignore"), "utf-8");
  } catch {
    return false;
  }
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#") && !l.startsWith("!"))
    .some((rule) => {
      const r = rule.replace(/^\//, "").replace(/\/$/, "");
      const re = new RegExp("^" + r.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
      return re.test(name);
    });
}

/**
 * .env files that are committed, or that nothing stops from being
 * committed. Asks git itself when the folder is a repository (exact
 * answers, honouring nested .gitignore files and global excludes), and
 * falls back to reading the top-level .gitignore otherwise.
 */
export async function checkEnvFiles(repoPath: string): Promise<Finding[]> {
  const walk = await walkRepo(repoPath, (n) => ENV_FILE.test(n) && !TEMPLATE.test(n));
  if (walk.files.length === 0) return [];

  const findings: Finding[] = [];
  const top = (await git(repoPath, ["rev-parse", "--show-toplevel"]))?.trim();

  if (top) {
    const tracked = new Set(
      ((await git(repoPath, ["ls-files", "-z", "--", "."])) ?? "").split("\0").filter(Boolean).map((p) => path.resolve(repoPath, p))
    );
    for (const file of walk.files) {
      const rel = toRelPosix(repoPath, file);
      const values = await assignedValues(file);
      if (tracked.has(path.resolve(file))) {
        if (values === 0) continue;
        findings.push({
          id: `envfile.committed.${rel}`,
          severity: "high",
          title: `${rel} is committed to git (${values} value(s))`,
          detail: `This file is tracked by git, so its values are in the repository history and in every clone. Treat every key in it as leaked: rotate them, then run "git rm --cached ${rel}", add it to .gitignore, and commit a ${rel.replace(/\.env.*$/, ".env.example")} with empty values instead. Deleting it in a new commit does not remove it from history.`,
          location: { file: rel },
        });
        continue;
      }
      const ignored = (await git(repoPath, ["check-ignore", "-q", "--", path.relative(repoPath, file)])) !== undefined;
      if (!ignored && values > 0) {
        findings.push({
          id: `envfile.not-ignored.${rel}`,
          severity: "medium",
          title: `${rel} is not in .gitignore`,
          detail: `It isn't committed yet, but nothing stops "git add ." from committing it. Add ".env*" (and "!.env.example") to .gitignore.`,
          location: { file: rel },
        });
      }
    }
    return findings;
  }

  for (const file of walk.files) {
    const rel = toRelPosix(repoPath, file);
    if ((await assignedValues(file)) === 0) continue;
    if (!(await gitignoreCovers(repoPath, path.basename(file)))) {
      findings.push({
        id: `envfile.not-ignored.${rel}`,
        severity: "medium",
        title: `${rel} is not covered by .gitignore`,
        detail: `This folder isn't a git repository (or git isn't installed), and the top-level .gitignore has no rule for this file. If the project is put into git, "git add ." would commit it. Add ".env*" (and "!.env.example") to .gitignore.`,
        location: { file: rel },
      });
    }
  }
  return findings;
}
