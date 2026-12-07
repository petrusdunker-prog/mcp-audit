import type { AuditReport, Finding, Severity } from "./types.js";
import { VERSION } from "./version.js";

interface RuleInfo {
  id: string;
  name: string;
  shortDescription: string;
}

// SARIF wants one stable rule per *category* of check, with many results
// sharing it — not a fresh rule per finding instance (our Finding.id is
// per-instance, e.g. "secret.known.aws-access-key-id.config.ts"). Bucket by
// id prefix into the handful of checks this tool actually runs.
// Checked first: any finding that means "this check could not fully run".
// They get their own rule so an incomplete scan is never filed under the
// check it failed to complete (e.g. deps.incomplete is not a vulnerability).
const INCOMPLETE_ID = /\.(incomplete|connect-failed|http-unexpected-status|stopped-after-crash|large-files-skipped|too-deep)$/;
const INCOMPLETE_RULE: RuleInfo = {
  id: "mcp-audit/scan-incomplete",
  name: "Scan incomplete",
  shortDescription: "A check could not fully run, so part of the target was NOT verified",
};

const RULE_CATALOG: { prefix: string; rule: RuleInfo }[] = [
  {
    prefix: "auth.",
    rule: { id: "mcp-audit/auth", name: "Authentication posture", shortDescription: "Missing or weak authentication on an MCP server's network transport" },
  },
  {
    prefix: "net.all-interfaces",
    rule: { id: "mcp-audit/net-all-interfaces", name: "Listens on every interface without auth", shortDescription: "An HTTP endpoint binds all network interfaces and requires no authentication" },
  },
  {
    prefix: "net.dns-rebinding",
    rule: { id: "mcp-audit/net-dns-rebinding", name: "No DNS rebinding protection", shortDescription: "A local MCP HTTP endpoint has no Host/Origin check and no authentication" },
  },
  {
    prefix: "net.cors-any-origin",
    rule: { id: "mcp-audit/net-cors-any-origin", name: "CORS allows any origin", shortDescription: "An unauthenticated HTTP endpoint lets any website read its responses" },
  },
  {
    prefix: "deps.",
    rule: { id: "mcp-audit/dependency-vulnerability", name: "Dependency vulnerability", shortDescription: "A dependency with a known vulnerability (OSV.dev)" },
  },
  {
    prefix: "secret.known.",
    rule: { id: "mcp-audit/secret-known-format", name: "Known-format secret", shortDescription: "A string matching a known credential format (AWS/GitHub/Slack/etc.)" },
  },
  {
    prefix: "secret.generic.",
    rule: { id: "mcp-audit/secret-generic", name: "Possible hardcoded credential", shortDescription: "A credential-sounding name assigned a literal string" },
  },
  {
    prefix: "perm.",
    rule: { id: "mcp-audit/permission-scope-mismatch", name: "Tool permission scope mismatch", shortDescription: "A tool's name reads as read-only but its description admits a mutating action" },
  },
  {
    prefix: "frontend.bundle-secret.",
    rule: { id: "mcp-audit/frontend-bundle-secret", name: "Secret in built website code", shortDescription: "A known-format secret inside build output that visitors download" },
  },
  {
    prefix: "frontend.public-secret-var.",
    rule: { id: "mcp-audit/frontend-public-secret-var", name: "Secret in a browser-exposed variable", shortDescription: "A secret-sounding variable with a public prefix (VITE_, NEXT_PUBLIC_, ...) is built into the website" },
  },
  {
    prefix: "frontend.source-maps",
    rule: { id: "mcp-audit/frontend-source-maps", name: "Source maps in build output", shortDescription: "Source maps that expose original source if deployed" },
  },
  {
    prefix: "toolflow.command-injection.",
    rule: { id: "mcp-audit/tool-command-injection", name: "Tool input reaches a shell or eval", shortDescription: "An MCP tool's input flows into exec/spawn with a shell/eval, so steered AI input can run commands" },
  },
  {
    prefix: "toolflow.path-traversal.",
    rule: { id: "mcp-audit/tool-path-traversal", name: "Tool input reaches a file path", shortDescription: "An MCP tool reads, writes or deletes files at a path from its input with no folder limit" },
  },
  {
    prefix: "toolflow.ssrf.",
    rule: { id: "mcp-audit/tool-ssrf", name: "Tool input chooses a URL host", shortDescription: "An MCP tool fetches a URL whose host comes from its input (SSRF)" },
  },
  {
    prefix: "toolflow.python-not-analysed",
    rule: { id: "mcp-audit/scan-incomplete", name: "Scan incomplete", shortDescription: "A check could not fully run, so part of the target was NOT verified" },
  },
  {
    prefix: "history.secret.",
    rule: { id: "mcp-audit/secret-in-git-history", name: "Secret in git history", shortDescription: "A known-format secret deleted from the files but still present in old commits" },
  },
  {
    prefix: "gitleaks.",
    rule: { id: "mcp-audit/gitleaks", name: "gitleaks finding", shortDescription: "A secret matched by gitleaks in files or git history (value redacted)" },
  },
  {
    prefix: "envfile.",
    rule: { id: "mcp-audit/env-file-exposure", name: ".env file committed or not ignored", shortDescription: "A .env file with values is tracked by git, or nothing stops it from being committed" },
  },
  {
    prefix: "mcpconfig.",
    rule: { id: "mcp-audit/mcp-config-credential", name: "Hardcoded credential in MCP config", shortDescription: "An MCP server's env, header, argument or URL in a config file holds a plain-text credential" },
  },
  {
    prefix: "annotation.",
    rule: { id: "mcp-audit/tool-annotation-mismatch", name: "Tool annotations don't match behaviour", shortDescription: "A tool's readOnlyHint/destructiveHint contradicts what its name says it does" },
  },
  {
    prefix: "registry.npmrc-token",
    rule: { id: "mcp-audit/npmrc-token", name: "Registry token in .npmrc", shortDescription: "An npm registry token is stored as plain text in .npmrc" },
  },
  {
    prefix: "registry.",
    rule: { id: "mcp-audit/package-source", name: "Unusual package source", shortDescription: "Packages are installed from a custom or insecure registry, an extra index, or straight from git/URLs" },
  },
  {
    prefix: "ignore.",
    rule: { id: "mcp-audit/ignore-file", name: "Ignore file problem", shortDescription: "A rule in .audit-mcp-ignore has no reason or has expired, so it was not applied" },
  },
  {
    prefix: "toxicflow.",
    rule: { id: "mcp-audit/toxic-flow", name: "Toxic flow across tools", shortDescription: "One server's tools can read untrusted content, reach private data and send data out, so injected text can chain them into a leak" },
  },
  {
    prefix: "agent.",
    rule: { id: "mcp-audit/agent-permissions", name: "Loosens an AI agent's permissions", shortDescription: "Code starts an AI agent with approvals off, or an installer pre-approves commands or adds hooks in AI settings" },
  },
  {
    prefix: "skill.",
    rule: { id: "mcp-audit/agent-skill-risk", name: "Risky agent skill", shortDescription: "A SKILL.md or its scripts hide instructions, download and run code, run hidden payloads or handle credentials next to a network call" },
  },
  {
    prefix: "injection.",
    rule: { id: "mcp-audit/prompt-injection", name: "Prompt injection in tool metadata", shortDescription: "A tool description contains text that tries to steer the AI (role markers, override language, hidden Unicode)" },
  },
  {
    prefix: "probe.input-validation.",
    rule: { id: "mcp-audit/probe-input-validation", name: "Weak input validation", shortDescription: "A tool accepted deliberately malformed input" },
  },
  {
    prefix: "probe.slow.",
    rule: { id: "mcp-audit/probe-slow", name: "Slow on malformed input", shortDescription: "A tool did not answer in time for deliberately malformed input" },
  },
  {
    prefix: "probe.crash.",
    rule: { id: "mcp-audit/probe-crash", name: "Crash on malformed input", shortDescription: "A server dropped the connection when a tool got malformed input" },
  },
  {
    prefix: "probe.rate-limit",
    rule: { id: "mcp-audit/probe-rate-limit", name: "No rate limiting observed", shortDescription: "No rate limiting showed up in a small burst of calls" },
  },
  {
    prefix: "live.",
    rule: { id: "mcp-audit/live-introspection", name: "Live introspection", shortDescription: "A finding from connecting to a running MCP server" },
  },
];

const FALLBACK_RULE: RuleInfo = {
  id: "mcp-audit/other",
  name: "Other",
  shortDescription: "Uncategorized mcp-audit finding",
};

function ruleFor(finding: Finding): RuleInfo {
  if (INCOMPLETE_ID.test(finding.id)) return INCOMPLETE_RULE;
  return RULE_CATALOG.find((r) => finding.id.startsWith(r.prefix))?.rule ?? FALLBACK_RULE;
}

function sarifLevel(severity: Severity): "error" | "warning" | "note" {
  switch (severity) {
    case "critical":
    case "high":
      return "error";
    case "medium":
      return "warning";
    default:
      return "note";
  }
}

/**
 * SARIF 2.1.0 output for GitHub code scanning. Only non-"info" findings
 * become SARIF results — the "info" ones are bookkeeping/summary lines
 * ("scanned N files", "not applicable", ...), not actionable alerts, and
 * would just be noise in GitHub's alert triage UI.
 */
export function toSarif(report: AuditReport): string {
  const actionable = report.findings.filter((f) => f.severity !== "info");
  const rulesUsed = new Map<string, RuleInfo>();

  const results = actionable.map((finding) => {
    const rule = ruleFor(finding);
    rulesUsed.set(rule.id, rule);

    // report.target is whatever path/command/URL the user passed on the
    // command line — it can be absolute, or not a filesystem path at all
    // (a live-mode shell command or URL). Neither is a valid repo-relative
    // SARIF artifact URI, so only emit a location when a check actually
    // attributed the finding to a specific file; otherwise omit it rather
    // than invent one GitHub would reject or mishandle.
    const uri = finding.location?.file;
    const line = finding.location?.line;

    return {
      ruleId: rule.id,
      level: sarifLevel(finding.severity),
      message: { text: `${finding.title} — ${finding.detail}` },
      ...(finding.confidence ? { properties: { confidence: finding.confidence } } : {}),
      ...(uri
        ? {
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri },
                  ...(line && line > 0 ? { region: { startLine: line } } : {}),
                },
              },
            ],
          }
        : {}),
    };
  });

  const sarif = {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "mcp-audit",
            informationUri: "https://github.com/petrusdunker-prog/mcp-audit",
            version: VERSION,
            rules: [...rulesUsed.values()].map((rule) => ({
              id: rule.id,
              name: rule.name,
              shortDescription: { text: rule.shortDescription },
            })),
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
