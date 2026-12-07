import { readFile } from "node:fs/promises";
import path from "node:path";
import type { AuditReport, Finding } from "./types.js";

/**
 * .audit-mcp-ignore: accepted findings, each with a written reason.
 *
 *   # comment
 *   secret.generic.test/*            : test fixtures use fake tokens
 *   toolflow.ssrf.src/proxy.ts.*     : host is checked by the gateway until 2027-03-01
 *
 * A pattern is a finding id where * matches anything. Rules without a
 * reason, or past their "until" date, are reported and NOT applied. Hidden
 * findings are always counted in the report, so nothing disappears silently.
 *
 * The file sits in the scanned folder, so whoever wrote the code also wrote
 * it. A rule must name a check family and something narrower ("*" or
 * "toolflow.*" are refused), and hidden HIGH/CRITICAL findings are named in
 * a LOW line rather than an info one. Scanning code you don't trust: use
 * --no-ignore, or --ignore-file with your own copy.
 */

export const IGNORE_FILE = ".audit-mcp-ignore";

export interface IgnoreRule {
  pattern: string;
  reason: string;
  until?: string;
  line: number;
  re: RegExp;
}

export interface ParsedIgnore {
  rules: IgnoreRule[];
  problems: Finding[];
}

/** "secret.*.fixtures/*" is fine; "*", "toolflow.*" and "*.foo" are too broad. */
export function tooBroad(pattern: string): boolean {
  const family = pattern.match(/^[a-z][a-z0-9-]*\./)?.[0];
  if (!family) return true;
  return pattern.slice(family.length).replace(/[*?]/g, "").replace(/^\.+/, "").length < 3;
}

const globToRegex = (glob: string) =>
  new RegExp("^" + glob.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");

export function parseIgnore(text: string, file = IGNORE_FILE, today = new Date().toISOString().slice(0, 10)): ParsedIgnore {
  const rules: IgnoreRule[] = [];
  const problems: Finding[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const sep = line.search(/\s:\s|\s:$|:\s/);
    const pattern = (sep >= 0 ? line.slice(0, sep) : line).trim();
    const reason = sep >= 0 ? line.slice(sep).replace(/^\s*:\s*/, "").trim() : "";
    if (!reason) {
      problems.push({
        id: `ignore.no-reason.${i + 1}`,
        severity: "low",
        title: `Ignore rule on line ${i + 1} has no reason, so it was not applied`,
        detail: `"${pattern}" in ${file}. Write why the finding is accepted after a colon, e.g. "${pattern} : test fixture with a fake key".`,
        location: { file, line: i + 1 },
      });
      return;
    }
    if (pattern.startsWith("ignore.")) return; // the ignore file can't hide its own warnings
    const until = reason.match(/\buntil (\d{4}-\d{2}-\d{2})\b/)?.[1];
    if (until && until < today) {
      problems.push({
        id: `ignore.expired.${i + 1}`,
        severity: "low",
        title: `Ignore rule on line ${i + 1} expired on ${until}, so it was not applied`,
        detail: `"${pattern}" (${reason}) in ${file}. Check whether the finding is fixed, then remove the rule or extend the date.`,
        location: { file, line: i + 1 },
      });
      return;
    }
    if (tooBroad(pattern)) {
      problems.push({
        id: `ignore.too-broad.${i + 1}`,
        severity: "low",
        title: `Ignore rule on line ${i + 1} is too broad, so it was not applied`,
        detail: `"${pattern}" in ${file} would hide every finding of a check (or everything). Start with the check family and narrow it to a file or id, e.g. "secret.generic.test/*" or "toolflow.ssrf.src/proxy.ts.*". Copy exact ids with --show-ids.`,
        location: { file, line: i + 1 },
      });
      return;
    }
    rules.push({ pattern, reason, until, line: i + 1, re: globToRegex(pattern) });
  });
  return { rules, problems };
}

/** Removes ignored findings and adds a summary of what was hidden. */
export function applyIgnore(report: AuditReport, parsed: ParsedIgnore, file = IGNORE_FILE): AuditReport {
  const used = new Map<IgnoreRule, number>();
  const kept: Finding[] = [];
  const serious = { critical: 0, high: 0 };
  for (const f of report.findings) {
    const rule = f.severity !== "info" && !f.id.startsWith("ignore.") ? parsed.rules.find((r) => r.re.test(f.id)) : undefined;
    if (rule) {
      used.set(rule, (used.get(rule) ?? 0) + 1);
      if (f.severity === "critical" || f.severity === "high") serious[f.severity]++;
    } else kept.push(f);
  }
  const extra: Finding[] = [...parsed.problems];
  const hidden = [...used.values()].reduce((a, b) => a + b, 0);
  if (hidden > 0) {
    const named = [serious.critical && `${serious.critical} CRITICAL`, serious.high && `${serious.high} HIGH`].filter(Boolean).join(", ");
    extra.push({
      id: "ignore.summary",
      // A hidden HIGH/CRITICAL shouldn't look like a footnote: the file may
      // have been written by the same person as the code being checked.
      severity: named ? "low" : "info",
      title: named
        ? `${hidden} finding(s) hidden by ${file} (${used.size} rule(s)), including ${named}`
        : `${hidden} finding(s) hidden by ${file} (${used.size} rule(s))`,
      detail: [...used.entries()].map(([r, n]) => `${r.pattern} (${n}): ${r.reason}`).join("; ").slice(0, 900) + ". Run with --no-ignore to see them.",
      location: { file },
    });
  }
  const unused = parsed.rules.filter((r) => !used.has(r));
  if (unused.length > 0) {
    extra.push({
      id: "ignore.unused",
      severity: "info",
      title: `${unused.length} rule(s) in ${file} matched nothing`,
      detail: `Lines ${unused.map((r) => r.line).join(", ")}. The finding may be fixed (remove the rule), or the pattern may be wrong (compare with --show-ids).`,
      location: { file, line: unused[0].line },
    });
  }
  return { ...report, findings: [...kept, ...extra] };
}

/**
 * Applies <root>/.audit-mcp-ignore, or `file` instead when given (a file you
 * keep yourself, for code you don't trust). A missing `file` is an error;
 * a missing default file just means nothing is ignored.
 */
export async function applyIgnoreFile(report: AuditReport, root: string, file?: string): Promise<AuditReport> {
  let text: string;
  try {
    text = await readFile(file ?? path.join(root, IGNORE_FILE), "utf-8");
  } catch (err) {
    if (file) throw new Error(`Can't read ignore file "${file}": ${err instanceof Error ? err.message : String(err)}`);
    return report;
  }
  const label = file ? path.basename(file) : IGNORE_FILE;
  return applyIgnore(report, parseIgnore(text, label), label);
}

/** For tools that don't apply the folder's ignore file: say that one is there. */
export async function noteUnappliedIgnoreFile(report: AuditReport, root: string): Promise<AuditReport> {
  let text: string;
  try {
    text = await readFile(path.join(root, IGNORE_FILE), "utf-8");
  } catch {
    return report;
  }
  const rules = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("#")).length;
  return {
    ...report,
    findings: [
      ...report.findings,
      {
        id: "ignore.not-applied",
        severity: "info",
        title: `${IGNORE_FILE} found (${rules} rule(s)) but not applied`,
        detail: "The folder's own ignore file was not trusted, so every finding is shown. Set apply_ignore_file to true if this is your own project.",
        location: { file: IGNORE_FILE },
      },
    ],
  };
}
