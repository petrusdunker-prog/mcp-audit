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
    rules.push({ pattern, reason, until, line: i + 1, re: globToRegex(pattern) });
  });
  return { rules, problems };
}

/** Removes ignored findings and adds a summary of what was hidden. */
export function applyIgnore(report: AuditReport, parsed: ParsedIgnore, file = IGNORE_FILE): AuditReport {
  const used = new Map<IgnoreRule, number>();
  const kept: Finding[] = [];
  for (const f of report.findings) {
    const rule = f.severity !== "info" && !f.id.startsWith("ignore.") ? parsed.rules.find((r) => r.re.test(f.id)) : undefined;
    if (rule) used.set(rule, (used.get(rule) ?? 0) + 1);
    else kept.push(f);
  }
  const extra: Finding[] = [...parsed.problems];
  const hidden = [...used.values()].reduce((a, b) => a + b, 0);
  if (hidden > 0) {
    extra.push({
      id: "ignore.summary",
      severity: "info",
      title: `${hidden} finding(s) hidden by ${file} (${used.size} rule(s))`,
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

/** Reads <root>/.audit-mcp-ignore if present and applies it. */
export async function applyIgnoreFile(report: AuditReport, root: string): Promise<AuditReport> {
  let text: string;
  try {
    text = await readFile(path.join(root, IGNORE_FILE), "utf-8");
  } catch {
    return report;
  }
  return applyIgnore(report, parseIgnore(text), IGNORE_FILE);
}
