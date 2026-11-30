import type { AuditReport, Finding } from "./types.js";
import { KNOWN_FORMAT_PATTERNS } from "./secretPatterns.js";

/**
 * A safe preview of a secret: the first 4 characters (usually a public
 * prefix like "AKIA" or "sk-a") and the length, never the rest. Enough to
 * find it in the file, useless to an attacker reading a CI log.
 */
export function maskSecret(value: string): string {
  if (value.length <= 8) return `•••• (${value.length} chars)`;
  return `${value.slice(0, 4)}… (${value.length} chars)`;
}

function redactText(text: string): string {
  let out = text;
  for (const p of KNOWN_FORMAT_PATTERNS) {
    out = out.replace(new RegExp(p.regex.source, p.regex.flags), (m) => maskSecret(m));
  }
  return out;
}

/**
 * Last line of defence before anything is printed, saved as a baseline or
 * turned into SARIF: any known-format secret that slipped into a title or
 * detail (a live server's tool description, an error message, a probe
 * response) is masked. Finding ids are left alone; they hold only a hash.
 */
export function redactReport(report: AuditReport): AuditReport {
  return {
    ...report,
    target: redactText(report.target),
    findings: report.findings.map((f: Finding) => ({ ...f, title: redactText(f.title), detail: redactText(f.detail) })),
  };
}
