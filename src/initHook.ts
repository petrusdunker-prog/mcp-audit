import { execFile } from "node:child_process";
import { readFile, writeFile, mkdir, chmod, stat } from "node:fs/promises";
import path from "node:path";
import { VERSION } from "./version.js";

const MARKER = "# >>> audit-mcp secret check >>>";
const END = "# <<< audit-mcp secret check <<<";

function git(cwd: string, args: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile("git", args, { cwd, windowsHide: true }, (err, stdout) => (err ? reject(err) : resolve(String(stdout).trim())));
  });
}

/**
 * The block the hook runs.
 * - Tries npm's cache first (--offline): about 1.5s, and it works without
 *   internet. Without that, an offline npx hangs for over a minute.
 * - Every outcome of `staged` prints "audit-mcp: " (with the colon), so if it is
 *   missing, npx itself failed (not cached yet) and it retries online once.
 * - If npx isn't on PATH (some GUI git clients) it warns and lets the commit
 *   through, rather than blocking every commit.
 */
export function hookBlock(failOn: string): string {
  const run = (offline: boolean) =>
    `npx --yes${offline ? " --offline" : ""} @petrusdunker/audit-mcp@${VERSION} staged --fail-on ${failOn} 2>&1`;
  return [
    MARKER,
    "if command -v npx >/dev/null 2>&1; then",
    `  audit_out=$(${run(true)}); audit_rc=$?`,
    '  case "$audit_out" in',
    '    *"audit-mcp: "*) ;;',
    `    *) audit_out=$(${run(false)}); audit_rc=$? ;;`,
    "  esac",
    '  printf "%s\\n" "$audit_out" >&2',
    '  [ "$audit_rc" -eq 0 ] || exit 1',
    "else",
    '  echo "audit-mcp: npx not found, so the secret check was skipped" >&2',
    "fi",
    END,
  ].join("\n");
}

async function exists(p: string): Promise<boolean> {
  try {
    await stat(p);
    return true;
  } catch {
    return false;
  }
}

export interface InitHookResult {
  file: string;
  action: "created" | "added" | "already-installed" | "updated";
}

/**
 * Installs a pre-commit hook that runs `audit-mcp staged`. Never replaces
 * someone's existing hook: our block goes right after its first line, so
 * an `exit 0` at the end of their script can't skip it. Running it again
 * updates the block in place. Works with core.hooksPath and husky.
 */
export async function initHook(cwd: string = process.cwd(), failOn = "high"): Promise<InitHookResult> {
  let top: string;
  try {
    top = await git(cwd, ["rev-parse", "--show-toplevel"]);
  } catch {
    throw new Error("Not inside a git repository. Run this from your project folder.");
  }

  // husky keeps the user's hooks in .husky/ (core.hooksPath points at
  // .husky/_, which husky generates and overwrites).
  let hooksDir: string;
  if (await exists(path.join(top, ".husky"))) {
    hooksDir = path.join(top, ".husky");
  } else {
    const p = await git(top, ["rev-parse", "--git-path", "hooks"]);
    hooksDir = path.isAbsolute(p) ? p : path.join(top, p);
  }
  const file = path.join(hooksDir, "pre-commit");
  const block = hookBlock(failOn);

  let action: InitHookResult["action"];
  let text: string;
  if (await exists(file)) {
    const old = await readFile(file, "utf-8");
    const start = old.indexOf(MARKER);
    const end = old.indexOf(END);
    if (start >= 0 && end > start) {
      text = old.slice(0, start) + block + old.slice(end + END.length);
      action = text === old ? "already-installed" : "updated";
    } else {
      const nl = old.indexOf("\n");
      text = old.startsWith("#!") && nl >= 0 ? `${old.slice(0, nl + 1)}${block}\n${old.slice(nl + 1)}` : `${block}\n${old}`;
      action = "added";
    }
  } else {
    text = `#!/bin/sh\n${block}\n`;
    action = "created";
  }

  if (action !== "already-installed") {
    await mkdir(hooksDir, { recursive: true });
    await writeFile(file, text, "utf-8");
  }
  await chmod(file, 0o755).catch(() => undefined);
  return { file, action };
}
