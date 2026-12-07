#!/usr/bin/env node
import { readFile, writeFile, stat } from "node:fs/promises";
import { Command, Option } from "commander";
import { auditSource } from "./modes/sourceScan.js";
import { auditLive } from "./modes/liveIntrospect.js";
import { auditProbe } from "./modes/probe.js";
import { auditConfigs } from "./modes/configAudit.js";
import { printReport, toJson } from "./report.js";
import { toSarif } from "./sarif.js";
import { hasFindingAtOrAbove, failsGate } from "./severity.js";
import { diffReports, printDrift, driftToJson } from "./drift.js";
import type { AuditReport, Severity } from "./types.js";
import { VERSION } from "./version.js";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
const FORMATS = ["text", "json", "sarif"] as const;

// Shared options. choices() makes commander reject a typo like
// "--fail-on hight" with an error, instead of silently never failing the
// build (an unknown severity used to match nothing, so CI always passed).
const formatOption = () => new Option("--format <format>", "output format").choices(FORMATS).default("text");
const failOnOption = () =>
  new Option("--fail-on <severity>", "exit 1 if any finding is at least this severe, or if the audit couldn't run").choices(SEVERITIES);

async function assertDirectory(target: string): Promise<void> {
  let isDir = false;
  try {
    isDir = (await stat(target)).isDirectory();
  } catch {
    throw new Error(`Path "${target}" does not exist. Nothing was scanned.`);
  }
  if (!isDir) throw new Error(`Path "${target}" is not a folder. Point scan at the server's folder.`);
}

interface OutputOpts {
  format?: "text" | "json" | "sarif";
  failOn?: Severity;
  showIds?: boolean;
}

function emitReport(report: AuditReport, opts: OutputOpts): void {
  switch (opts.format) {
    case "sarif":
      console.log(toSarif(report));
      break;
    case "json":
      console.log(toJson(report));
      break;
    default:
      printReport(report, { showIds: opts.showIds });
  }

  if (opts.failOn && failsGate(report, opts.failOn)) {
    process.exitCode = 1;
  }
}

async function readBaseline(file: string): Promise<AuditReport> {
  let raw: string;
  try {
    raw = await readFile(file, "utf-8");
  } catch (err) {
    throw new Error(
      `Could not read baseline file "${file}": ${String(err instanceof Error ? err.message : err)}. ` +
        `Create one first with --write-baseline ${file}.`
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`Baseline file "${file}" is not valid JSON.`);
  }
  if (!parsed || typeof parsed !== "object" || !Array.isArray((parsed as AuditReport).findings)) {
    throw new Error(`Baseline file "${file}" doesn't look like an mcp-audit report (missing a findings array).`);
  }
  // Every finding needs a string id and a known severity, or the diff would
  // silently mis-classify entries as new/resolved.
  const bad = (parsed as AuditReport).findings.findIndex(
    (f) =>
      !f ||
      typeof f !== "object" ||
      typeof (f as { id?: unknown }).id !== "string" ||
      !SEVERITIES.includes((f as { severity?: unknown }).severity as Severity)
  );
  if (bad >= 0) {
    throw new Error(
      `Baseline file "${file}" has an invalid finding at position ${bad} (needs a string "id" and a severity of ${SEVERITIES.join("/")}).`
    );
  }
  return parsed as AuditReport;
}

/** Baseline mode: diff instead of reporting the full point-in-time state.
 *  --fail-on applies only to new or worse findings — the baseline is, by
 *  definition, already-accepted state, not something to fail the job over
 *  every single run. */
async function emitDrift(report: AuditReport, baselineFile: string, opts: OutputOpts): Promise<void> {
  const baseline = await readBaseline(baselineFile);
  const drift = diffReports(baseline, report);

  switch (opts.format) {
    case "sarif":
      throw new Error("--baseline with --format sarif isn't supported yet — use text or json.");
    case "json":
      console.log(driftToJson(drift));
      break;
    default:
      printDrift(drift);
  }

  if (opts.failOn) {
    const newOnly: AuditReport = { ...report, findings: drift.entries.filter((e) => e.status !== "resolved").map((e) => e.finding) };
    const couldNotRun = report.findings.some((f) => f.incomplete === true);
    if (couldNotRun || hasFindingAtOrAbove(newOnly, opts.failOn)) {
      process.exitCode = 1;
    }
  }
}

const program = new Command();

program
  .name("mcp-audit")
  .description("Security auditor for MCP servers")
  .enablePositionalOptions()
  .version(VERSION);

program
  .command("scan <path>")
  .description("Static scan of a local MCP server repo (Mode A)")
  .addOption(formatOption())
  .addOption(failOnOption())
  .option("--baseline <file>", "diff against a previously saved report instead of printing the full state")
  .option("--write-baseline <file>", "save this scan's report for a future --baseline comparison")
  .option("--history", "also scan git history for keys deleted from the files but still in old commits")
  .option("--gitleaks", "also run gitleaks (if installed) over files and history, redacted")
  .option("--no-ignore", "don't apply .audit-mcp-ignore (show every finding)")
  .option("--ignore-file <file>", "apply this ignore file instead of the scanned folder's (for code you don't trust)")
  .option("--show-ids", "print each finding's id (to copy into .audit-mcp-ignore)")
  .action(
    async (
      path: string,
      opts: { format: string; failOn?: string; baseline?: string; writeBaseline?: string; history?: boolean; gitleaks?: boolean; ignore: boolean; ignoreFile?: string; showIds?: boolean }
    ) => {
      try {
        await assertDirectory(path);
      } catch (err) {
        console.error(err instanceof Error ? err.message : String(err));
        process.exitCode = 2;
        return;
      }
      if (opts.ignoreFile && !opts.ignore) {
        console.error("Use either --no-ignore or --ignore-file, not both.");
        process.exitCode = 2;
        return;
      }
      let report;
      try {
        report = await auditSource(path, { history: opts.history === true, gitleaks: opts.gitleaks === true, ignore: opts.ignore, ignoreFile: opts.ignoreFile });
      } catch (err) {
        console.error(err instanceof Error ? err.message : String(err));
        process.exitCode = 2;
        return;
      }
      const outputOpts = { format: opts.format as OutputOpts["format"], failOn: opts.failOn as Severity | undefined, showIds: opts.showIds === true };

      // Diff against the pre-existing baseline before possibly overwriting
      // it below — so `--baseline x --write-baseline x` means "compare
      // against what's there now, then accept the new state as the
      // baseline going forward" in one command.
      if (opts.baseline) {
        try {
          await emitDrift(report, opts.baseline, outputOpts);
        } catch (err) {
          console.error(err instanceof Error ? err.message : String(err));
          process.exitCode = 1;
          return;
        }
      } else {
        emitReport(report, outputOpts);
      }

      if (opts.writeBaseline) {
        await writeFile(opts.writeBaseline, toJson(report), "utf-8");
      }
    }
  );

program
  .command("live [command] [args...]")
  .description(
    "Introspect an MCP server's declared tools (Mode B) — launch over stdio, or dial --url with no credentials"
  )
  .passThroughOptions()
  .enablePositionalOptions()
  .option("-u, --url <url>", "HTTP(S) URL to connect to instead of spawning a stdio command")
  .option("--read-resources", "also read resource contents and scan them for prompt injection (read-only)")
  .addOption(formatOption())
  .addOption(failOnOption())
  .action(
    async (
      command: string | undefined,
      args: string[],
      opts: { url?: string; format: string; failOn?: string; readResources?: boolean }
    ) => {
      if (!opts.url && !command) {
        console.error("Provide either a stdio <command> or --url <url>");
        process.exitCode = 1;
        return;
      }
      const report = await auditLive({ command, args, url: opts.url, readResources: opts.readResources === true });
      emitReport(report, { format: opts.format as OutputOpts["format"], failOn: opts.failOn as Severity | undefined });
    }
  );

program
  .command("probe <command> [args...]")
  .description(
    "Dynamic input-validation + rate-limit probing (opt-in, stdio-only — never --url, see README before using this)"
  )
  .passThroughOptions()
  .enablePositionalOptions()
  .option("--allow-writes", "also call tools that may change data, send or spend (input is still malformed)", false)
  .addOption(formatOption())
  .addOption(failOnOption())
  .action(async (command: string, args: string[], opts: { format: string; failOn?: string; allowWrites?: boolean }) => {
    const report = await auditProbe({ command, args, allowWrites: opts.allowWrites === true });
    emitReport(report, { format: opts.format as OutputOpts["format"], failOn: opts.failOn as Severity | undefined });
  });

program
  .command("config [files...]")
  .description(
    "Check your AI clients' MCP config files (Claude Code/Desktop, Cursor, Windsurf, Gemini, Codex, VS Code) for plain-text keys"
  )
  .addOption(formatOption())
  .addOption(failOnOption())
  .action(async (files: string[], opts: { format: string; failOn?: string }) => {
    const report = await auditConfigs(files);
    emitReport(report, { format: opts.format as OutputOpts["format"], failOn: opts.failOn as Severity | undefined });
  });

program
  .command("serve")
  .description(
    "Run audit-mcp as a read-only MCP server on stdio, so an AI client can scan your projects (local scans only)"
  )
  .option("--root <dir...>", "folder(s) the AI may scan (default: the current folder)")
  .action(async (opts: { root?: string[] }) => {
    try {
      const { serveStdio } = await import("./mcpServer.js");
      await serveStdio({ roots: opts.root });
    } catch (err) {
      console.error(err instanceof Error ? err.message : String(err));
      process.exitCode = 2;
    }
  });

program
  .command("staged")
  .description("Check the files staged for commit for secrets and .env files (used by the pre-commit hook; offline)")
  .addOption(formatOption())
  .addOption(
    new Option("--fail-on <severity>", "exit 1 if any finding is at least this severe").choices(SEVERITIES).default("high")
  )
  .option("--no-ignore", "don't apply .audit-mcp-ignore")
  .action(async (opts: { format: string; failOn: Severity; ignore: boolean }) => {
    const { auditStaged } = await import("./modes/stagedScan.js");
    let report: AuditReport;
    try {
      report = await auditStaged(process.cwd(), { ignore: opts.ignore });
    } catch (err) {
      console.error(`audit-mcp: ${err instanceof Error ? err.message : String(err)}`);
      process.exitCode = 2;
      return;
    }
    const blocking = hasFindingAtOrAbove(report, opts.failOn);
    if (opts.format === "text" && !blocking) {
      // Quiet when the commit is fine: one line, not a report.
      const warn = report.findings.filter((f) => f.severity !== "info").length;
      console.error(`audit-mcp: no secrets in staged files${warn ? ` (${warn} lower-severity note(s): run "audit-mcp staged --fail-on info" to see them)` : ""}.`);
      return;
    }
    emitReport(report, { format: opts.format as OutputOpts["format"], failOn: opts.failOn });
    if (blocking && opts.format === "text") {
      console.error(
        "\naudit-mcp: commit blocked. Take the key out of the file (use an environment variable or an ignored .env), then git add it again.\n" +
          "If the key was real and has ever been pushed or shared, rotate it too.\n" +
          "Sure it's a false positive? Commit with: git commit --no-verify"
      );
    }
  });

program
  .command("init-hook")
  .description("Install a git pre-commit hook that blocks commits containing secrets (keeps any existing hook)")
  .addOption(
    new Option("--fail-on <severity>", "block the commit at this severity or above").choices(SEVERITIES).default("high")
  )
  .action(async (opts: { failOn: string }) => {
    try {
      const { initHook } = await import("./initHook.js");
      const r = await initHook(process.cwd(), opts.failOn);
      const what = { created: "Created", added: "Added the secret check to your existing", updated: "Updated", "already-installed": "Already installed in" }[r.action];
      console.log(`${what} pre-commit hook: ${r.file}\nCommits containing keys or .env files will now be blocked.`);
    } catch (err) {
      console.error(err instanceof Error ? err.message : String(err));
      process.exitCode = 1;
    }
  });

program
  .command("install-skill")
  .description("Install the secure-ship Claude skill (a guided pre-release security check) into ~/.claude/skills")
  .option("--project", "install into ./.claude/skills (this project only) instead")
  .option("--dir <folder>", "install into this skills folder instead")
  .option("--force", "replace an existing copy")
  .action(async (opts: { project?: boolean; dir?: string; force?: boolean }) => {
    try {
      const { installSkill } = await import("./installSkill.js");
      const file = await installSkill(opts);
      console.log(`Installed the secure-ship skill: ${file}\nIn Claude Code, ask "is this safe to ship?" or run /secure-ship.`);
    } catch (err) {
      console.error(err instanceof Error ? err.message : String(err));
      process.exitCode = 1;
    }
  });

program.parseAsync(process.argv);
