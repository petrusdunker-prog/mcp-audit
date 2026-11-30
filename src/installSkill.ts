import { readFile, writeFile, mkdir, access } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { VERSION } from "./version.js";

export const SKILL_NAME = "secure-ship";

/** The SKILL.md shipped in the package (skills/secure-ship/SKILL.md). */
export function bundledSkillPath(): string {
  return path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "skills", SKILL_NAME, "SKILL.md");
}

export interface InstallSkillOptions {
  /** Install into <cwd>/.claude/skills instead of ~/.claude/skills. */
  project?: boolean;
  /** Explicit skills folder (overrides project/home). */
  dir?: string;
  /** Replace an existing copy. */
  force?: boolean;
}

/**
 * Copies the secure-ship skill into a Claude skills folder. The npx commands
 * inside are pinned to this version, so the skill doesn't silently start
 * running a newer, unreviewed release. Returns the file written.
 */
export async function installSkill(opts: InstallSkillOptions = {}): Promise<string> {
  const base = opts.dir ?? (opts.project ? path.join(process.cwd(), ".claude", "skills") : path.join(os.homedir(), ".claude", "skills"));
  const target = path.join(base, SKILL_NAME, "SKILL.md");
  if (!opts.force) {
    let exists = false;
    try {
      await access(target);
      exists = true;
    } catch {
      /* not there yet */
    }
    if (exists) throw new Error(`${target} already exists. Re-run with --force to replace it.`);
  }
  const text = (await readFile(bundledSkillPath(), "utf-8")).replaceAll("@petrusdunker/audit-mcp@latest", `@petrusdunker/audit-mcp@${VERSION}`);
  await mkdir(path.dirname(target), { recursive: true });
  await writeFile(target, text, "utf-8");
  return target;
}
