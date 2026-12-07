export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  detail: string;
  /** Repo-relative path this finding points to, when it has one (not every
   *  check is file-specific — e.g. live/permission findings aren't). Always
   *  forward-slash, even on Windows, since this feeds SARIF artifact URIs. */
  location?: { file: string; line?: number };
  /** How sure the check is, for findings that come from code analysis
   *  rather than an exact match. */
  confidence?: "high" | "medium" | "low";
  /** Set when the audit could not run (no connection, nothing checked).
   *  Any --fail-on gate fails on it, whatever its severity: a check that
   *  didn't happen must not pass CI. */
  incomplete?: true;
}

export interface AuditReport {
  target: string;
  mode: "source" | "live" | "config";
  findings: Finding[];
}
