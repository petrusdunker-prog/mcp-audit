import { readFile } from "node:fs/promises";
import { walkRepo, walkLimitFindings } from "../fileWalk.js";
import { lineOf } from "../lineOf.js";
import { KNOWN_FORMAT_PATTERNS, isPlaceholderMatch, isFirebaseWebConfig, TEST_PATH } from "../secretPatterns.js";
import { maskSecret } from "../mask.js";
import { createHash } from "node:crypto";
import path from "node:path";
import type { Finding } from "../types.js";
import { toRelPosix } from "../relPath.js";

const SCAN_EXTENSIONS = new Set([
  ".ts",
  ".js",
  ".mjs",
  ".cjs",
  ".tsx",
  ".jsx",
  ".json",
  ".yml",
  ".yaml",
  ".toml",
  ".ini",
  ".env",
  // Web files with inline scripts (single-file apps keep keys here).
  ".html",
  ".htm",
  ".vue",
  ".svelte",
  ".astro",
  // Other server languages (Python MCP servers are common).
  ".py",
  ".go",
  ".rb",
  ".php",
  ".java",
  ".kt",
  ".cs",
  ".rs",
  // Scripts and config.
  ".sh",
  ".bash",
  ".ps1",
  ".tf",
  ".tfvars",
  ".properties",
  ".conf",
  ".cfg",
  ".xml",
  ".gradle",
  ".mts",
  ".cts",
]);

const IGNORED_FILES = new Set(["package-lock.json", "pnpm-lock.yaml", "yarn.lock"]);


// Generic signal: a string literal assigned to a credential-sounding name.
// Much noisier than the known-format patterns — flagged at lower severity
// and filtered against obvious placeholders.
const GENERIC_ASSIGNMENT_PATTERN =
  /\b(api[_-]?key|apikey|secret|token|password|passwd|client[_-]?secret)\s*[:=]\s*["'`]([^"'`\n]{12,})["'`]/gi;

const PLACEHOLDER_PATTERN =
  /^(your|my|xxx+|placeholder|change[_-]?me|example|dummy|test|fake|insert|replace|\.\.\.|null|undefined)/i;

// "...?token=" + encodeURIComponent(t) + "...": the quote after token= CLOSES
// a string, so the "value" is the code between two strings. A real key that
// starts with "+" doesn't go on as an expression and end on an operator.
const JOINED_CODE = /^\s*\+\s+[\w$(\["'`]|^\s*\+[A-Za-z_$][\w$.]*\(/;

/** Files the secret scan reads (by name). */
export function isSecretScanFile(name: string): boolean {
  const base = path.basename(name);
  return !IGNORED_FILES.has(base) && (SCAN_EXTENSIONS.has(path.extname(base)) || base.startsWith(".env"));
}

/** Secret findings for one file's text. `rel` is the path shown in reports. */
export function scanTextForSecrets(content: string, rel: string): { findings: Finding[]; knownHits: number; genericHits: number } {
  const findings: Finding[] = [];
  let knownHits = 0;
  let genericHits = 0;
  for (const pattern of KNOWN_FORMAT_PATTERNS) {
    const regex = new RegExp(pattern.regex);
    let match: RegExpExecArray | null;
    while ((match = regex.exec(content))) {
      if (isPlaceholderMatch(pattern, match[0])) continue;
      if (pattern.validate && !pattern.validate(match[0])) continue;
      knownHits++;
      // Hash of the matched text, not position — same reasoning as the
      // generic check's id below: stable across unrelated edits, and
      // lets two different real matches of the same pattern in one file
      // show up as distinct findings instead of colliding.
      const matchHash = createHash("sha1").update(match[0]).digest("hex").slice(0, 10);
      if (pattern.id === "google-api-key" && isFirebaseWebConfig(content, match.index)) {
        knownHits--;
        findings.push({
          id: `secret.firebase-web-key.${rel}.${matchHash}`,
          severity: "low",
          title: `Firebase web API key in ${rel} (public by design)`,
          detail: `This Google-format key (${maskSecret(match[0])}) is part of a Firebase web config, which every visitor's browser receives anyway, so the key itself isn't the risk. What protects your data is Firebase Security Rules: make sure the database isn't still in "test mode" (open to anyone), and restrict the key to your domains in Google Cloud.`,
          location: { file: rel, line: lineOf(content, match.index) },
        });
        continue;
      }
      findings.push({
        id: `secret.known.${pattern.id}.${rel}.${matchHash}`,
        severity: TEST_PATH.test(rel) ? "medium" : "critical",
        title: TEST_PATH.test(rel) ? `${pattern.label} shape in test file ${rel} (likely a fake, verify)` : `Likely ${pattern.label} found in ${rel}`,
        detail: `Matched the known shape of ${/^[AEIOU]/i.test(pattern.label) ? "an" : "a"} ${pattern.label} (${maskSecret(match[0])}). If this is real, rotate the credential and scrub it from git history, not just this file.`,
        location: { file: rel, line: lineOf(content, match.index) },
      });
    }
  }

  const genericRegex = new RegExp(GENERIC_ASSIGNMENT_PATTERN);
  let match: RegExpExecArray | null;
  while ((match = genericRegex.exec(content))) {
    const value = match[2];
    if (PLACEHOLDER_PATTERN.test(value)) continue;
    if (JOINED_CODE.test(value) && /[+,;:?([{)&|>]\s*$/.test(value) && /=["'`]$/.test(match[0].slice(0, match[0].length - value.length - 1))) {
      // Resume at the string that opens next: it may hold a real assignment.
      genericRegex.lastIndex = match.index + match[0].length - 1;
      continue;
    }
    const inTest = TEST_PATH.test(rel);
    genericHits++;
    // Identity is the matched keyword+value, not the character offset —
    // an unrelated edit earlier in the file shifts every later offset,
    // which would otherwise make drift detection (Phase 7) see the same
    // literal match as "resolved" and "new" on the next run for no real
    // reason. Hash just keeps the id short and filename-safe.
    const matchHash = createHash("sha1").update(`${match[1]}:${value}`).digest("hex").slice(0, 10);
    findings.push({
      id: `secret.generic.${rel}.${matchHash}`,
      severity: inTest ? "low" : "medium",
      title: `Possible hardcoded credential in ${rel}${inTest ? " (test file, likely a fake)" : ""}`,
      detail: `Found a string literal assigned to a credential-sounding name: ${match[1]} = "${maskSecret(value)}". Could be real, or a test/example value — this heuristic can't tell the difference, verify manually.`,
      location: { file: rel, line: lineOf(content, match.index) },
    });
  }
  return { findings, knownHits, genericHits };
}

/**
 * Scans source/config files for hardcoded secrets: a small set of specific,
 * low-false-positive known credential formats (CRITICAL), plus a much
 * noisier generic "credential-sounding name assigned a literal string"
 * heuristic (MEDIUM), filtered against obvious placeholder values. Neither
 * is a guarantee — this cannot tell a real leaked secret from a
 * convincing-looking test fixture.
 */
export async function checkSecrets(repoPath: string): Promise<Finding[]> {
  const walk = await walkRepo(repoPath, (name) => isSecretScanFile(name));
  const files = walk.files;
  const findings: Finding[] = [];
  let knownHits = 0;
  let genericHits = 0;

  for (const file of files) {
    let content: string;
    try {
      content = await readFile(file, "utf-8");
    } catch {
      continue;
    }
    const r = scanTextForSecrets(content, toRelPosix(repoPath, file));
    findings.push(...r.findings);
    knownHits += r.knownHits;
    genericHits += r.genericHits;
  }

  findings.push(...walkLimitFindings("secret", "Secret scan", repoPath, walk));

  findings.push({
    id: "secret.summary",
    severity: "info",
    title: `Scanned ${files.length} file(s) for leaked secrets`,
    detail: `${knownHits} known-format match(es), ${genericHits} generic suspicious-assignment match(es).`,
  });

  return groupTestFileGuesses(findings);
}

/** Below this many, test-file guesses are listed one by one. */
const GROUP_AT = 3;

/**
 * Generic guesses in test files are nearly always fake values, and a repo
 * with a test suite can have dozens (26 in one real server). Listed one by
 * one they bury everything else, so from GROUP_AT on they become one LOW
 * finding that still names every spot. Known-format keys are never grouped.
 */
export function groupTestFileGuesses(findings: Finding[]): Finding[] {
  const guesses = findings.filter((f) => f.id.startsWith("secret.generic.") && f.severity === "low");
  if (guesses.length < GROUP_AT) return findings;
  const spots = guesses.map((f) => `${f.location?.file}:${f.location?.line ?? "?"}`);
  const files = new Set(guesses.map((f) => f.location?.file));
  return [
    ...findings.filter((f) => !guesses.includes(f)),
    {
      id: "secret.generic.test-files",
      severity: "low",
      title: `${guesses.length} possible credentials in ${files.size} test file(s), likely fake test values`,
      detail: `A credential-sounding name is given a literal string at: ${spots.slice(0, 15).join(", ")}${spots.length > 15 ? `, and ${spots.length - 15} more` : ""}. In test files these are almost always made-up values; check any that look real. To accept them, add "secret.generic.test-files : <reason>" to .audit-mcp-ignore.`,
      location: guesses[0].location,
    },
  ];
}
