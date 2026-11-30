import path from "node:path";
import { realpath } from "node:fs/promises";

const ROOT = "/srv/notes";

// The recommended fix: path.relative must not climb out.
export async function insideRoot(p: string): Promise<string> {
  const real = await realpath(path.resolve(ROOT, p));
  const rel = path.relative(ROOT, real);
  if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error("outside");
  return real;
}

// A plain prefix check: better than nothing, but /srv/notes-evil passes.
export function underRoot(p: string): string {
  const full = path.resolve(ROOT, p);
  if (!full.startsWith(ROOT)) throw new Error("outside");
  return full;
}

// Looks like a guard but checks nothing.
export function tidyPath(p: string): string {
  return path.relative(ROOT, path.resolve(ROOT, p));
}
