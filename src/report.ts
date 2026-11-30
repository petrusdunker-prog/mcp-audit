import type { AuditReport } from "./types.js";
import { severityRank, SEVERITY_LABEL } from "./severity.js";

/** The plain-text report, as one string. */
export function formatReport(report: AuditReport): string {
  const lines = [`\nmcp-audit report — target: ${report.target} (mode: ${report.mode})\n`];

  if (report.findings.length === 0) {
    lines.push("No findings.");
    return lines.join("\n");
  }

  const sorted = [...report.findings].sort(
    (a, b) => severityRank(a.severity) - severityRank(b.severity)
  );

  for (const finding of sorted) {
    const where = finding.location ? ` [${finding.location.file}${finding.location.line ? `:${finding.location.line}` : ""}]` : "";
    lines.push(`${SEVERITY_LABEL[finding.severity]} ${finding.title}${finding.confidence ? ` (confidence: ${finding.confidence})` : ""}${where}`);
    lines.push(`  ${finding.detail}`);
  }

  lines.push(`\n${sorted.length} finding(s).`);
  return lines.join("\n");
}

export function printReport(report: AuditReport): void {
  console.log(formatReport(report));
}

export function toJson(report: AuditReport): string {
  return JSON.stringify(report, null, 2);
}
