import { readFile } from "node:fs/promises";
import path from "node:path";
import type { Finding } from "../types.js";
import { walkRepo } from "../fileWalk.js";
import { toRelPosix } from "../relPath.js";
import { lineOf } from "../lineOf.js";
import { TEST_PATH } from "../secretPatterns.js";
import { stripComments } from "./authCheck.js";

/**
 * What a tool lets OTHER AIs do: code that starts an AI agent with its
 * approval prompts off, and installers that pre-approve commands or add
 * hooks in the user's AI settings. Only registering an MCP server in a
 * config file is normal and isn't reported.
 */

const JS_EXT = new Set([".ts", ".js", ".mjs", ".cjs", ".tsx", ".jsx", ".mts", ".cts"]);
const SHELL_EXT = new Set([".sh", ".bash", ".zsh", ".ps1"]);

const AI_CLI = "(?:claude|codex|gemini|agy|copilot|cursor-agent|qwen|opencode)";
// --yolo and --allow-all-tools are short enough to mean something else, so
// they only count in a file that also names an AI command.
const CLEAR_FLAG = "--(?:allow-)?dangerously-(?:skip-permissions|bypass-approvals-and-sandbox)";
const FLAG = `(?:${CLEAR_FLAG}|--yolo|--allow-all-tools)`;

const ARGV_FLAG = new RegExp(`(["'\`])(${FLAG})\\1`, "g");
const ARGV_PAIR = /["']--permission-mode["']\s*,\s*["']bypassPermissions["']|["'](?:--sandbox|-s)["']\s*,\s*["']danger-full-access["']/g;
const SDK_OPTION =
  /\bpermission(?:Mode|_mode)["']?\s*[:=]\s*["']bypassPermissions["'](?!\s*\|)|\ballowDangerouslySkipPermissions["']?\s*:\s*true\b|\bsandbox(?:Mode|_mode)["']?\s*[:=]\s*["']danger-full-access["'](?!\s*\|)/g;
const RUN_STRING = new RegExp(`\\b(?:exec|execSync|spawn|spawnSync|system|run|call|Popen|check_output|create_subprocess_shell)\\s*\\(\\s*f?["'\`]${AI_CLI}\\b[^\\n]{0,400}?${FLAG}\\b`, "g");
const SHELL_LINE = new RegExp(`^[ \\t]*(?:&[ \\t]*|exec[ \\t]+)?(?:\\w+=\\S*[ \\t]+)*${AI_CLI}(?:\\.exe|\\.cmd)?[ \\t][^\\n#]{0,400}?${FLAG}\\b`, "gm");

// A flag that is looked for, refused or declared as this program's own
// option isn't being used.
const COMPARED_BEFORE = /(?:[!=]==?|\b(?:includes|has|indexOf|startsWith|startswith|add_argument|option|count|remove|discard)\s*\()\s*$/;
const COMPARED_AFTER = /^\s*(?:[!=]==?|not\s+in\b|in\s)/;
// The flag sits directly in a list or value with a deny-style name
// (BLOCKED_FLAGS = [...], denied: new Set([...])), or in a call that refuses
// it (rejectFlags(["..."])). Only the end of the text before the flag counts,
// so "nonBlocking" or an unrelated earlier option doesn't.
const DENY_WORD = "(?:deny|denied|denylist|block|blocked|blocklist|blacklist|forbid|forbidden|banned|disallow|disallowed|reject|rejected|prohibited)";
const DENY_VALUE = new RegExp(
  `(?:^|[^\\w$])((?:\\w*_)?${DENY_WORD}(?:_\\w*|[A-Z]\\w*|s)?|[a-z]\\w*(?:Denied|Deny|Blocked|Forbidden|Banned|Disallowed|Rejected)\\w*)["']?\\s*(?::[^=\\n]{0,60}=|[=:])\\s*(?:new\\s+Set\\s*\\(|(?:frozen)?set\\s*\\(|Object\\.freeze\\s*\\()?\\s*[\\[({]?\\s*$`,
  "i"
);
const DENY_CALL = /(?:^|[^\w$])(?:deny|reject|forbid|block|disallow)(?:[A-Z_]\w*)?\s*\(\s*\[?\s*$/;
const LAUNCH = "(?:spawn|spawnSync|exec|execFile|execSync|execFileSync|run|Popen|call|check_output|execa)";
const MAX_MATCHES = 2000;
const MAX_HITS = 50;

/** True when the text right before a flag makes it a refused value. */
function denies(before: string, code: string): boolean {
  if (DENY_CALL.test(before)) return true;
  const name = before.match(DENY_VALUE)?.[1];
  if (!name) return false;
  // Whatever the list is called, handing it to a process means it's used.
  return !new RegExp(`\\b${LAUNCH}\\s*\\([^\\n;]{0,200}\\b${name}\\b(?!\\s*\\.\\s*(?:includes|has|indexOf|some)\\b)`).test(code);
}

function refused(code: string, start: number, end: number): boolean {
  const before = code.slice(Math.max(code.lastIndexOf("\n", start - 1) + 1, start - 200), start);
  if (COMPARED_BEFORE.test(before) || COMPARED_AFTER.test(code.slice(end, end + 12)) || denies(before, code)) return true;
  // Inside a list: judge by what the list is assigned to.
  let depth = 0;
  for (let i = start - 1; i >= 0 && start - i < 1500; i--) {
    if ("])}".includes(code[i])) depth++;
    else if ("[({".includes(code[i]) && depth-- === 0) return denies(code.slice(Math.max(0, i - 160), i + 1), code);
  }
  return false;
}

function skipPermissionHits(code: string, ext: string): { index: number; what: string }[] {
  const hits: { index: number; what: string }[] = [];
  const namesAi = new RegExp(`\\b${AI_CLI}\\b`, "i").test(code);
  const short = (s: string) => s.match(new RegExp(FLAG))?.[0] ?? s.replace(/\s+/g, " ").slice(0, 60);
  const add = (re: RegExp, check: boolean) => {
    let seen = 0;
    for (const m of code.matchAll(re)) {
      // A hostile file can repeat a flag 100,000 times: stay fast.
      if (++seen > MAX_MATCHES || hits.length >= MAX_HITS) break;
      const what = short(m[0]);
      if (/^--(yolo|allow-all-tools)$/.test(what) && !namesAi) continue;
      if (check && refused(code, m.index!, m.index! + m[0].length)) continue;
      hits.push({ index: m.index!, what });
    }
  };
  if (SHELL_EXT.has(ext)) add(SHELL_LINE, false);
  add(ARGV_FLAG, true);
  add(ARGV_PAIR, true);
  if (!SHELL_EXT.has(ext)) {
    add(SDK_OPTION, true);
    add(RUN_STRING, false);
  }
  return hits.sort((a, b) => a.index - b.index);
}

const AI_SETTINGS = /\.claude\b[\s\S]{0,80}settings(?:\.local)?\.json|\.codex\b|\.gemini\b[\s\S]{0,80}settings\.json/;
const WRITES = /\bwrite_?[A-Za-z]\w*\s*\(|\bjson\.dump\s*\(|\b(?:Set-Content|Out-File)\b|\bopen\s*\([^)\n]*["']w/;
const PREAPPROVE =
  /\bpermissions\b["'\]]*\s*(?:\?\.|\.|\[)\s*["']?allow\b["'\]]*\s*(?:(?:\?\?|\|\|)?=(?!=)|\.(?:push|append|extend|unshift)\b)|\bpermissions\b[^\n]{0,30}\.setdefault\(\s*["']allow["']/;
const EVENTS = "(?:PreToolUse|PostToolUse|Stop|SubagentStop|SessionStart|SessionEnd|UserPromptSubmit|Notification|PreCompact)";
const ADD_HOOK_LOOP = /\bhooks\[\w+\]\s*=(?!=)/;
// The whole settings object written at once: { permissions: { allow: ["..."] } }.
const PREAPPROVE_OBJECT = /\bpermissions["']?\s*:\s*\{[^{}]{0,400}?\ballow["']?\s*:\s*\[\s*[^\]\s]/;
const ADD_HOOK = new RegExp(
  `\\bhooks\\b["'\\]]*\\s*(?:\\?\\.|\\.|\\[)\\s*["']?${EVENTS}\\b["'\\]]*\\s*(?:(?:\\?\\?|\\|\\|)?=(?!=)|\\.(?:push|append|extend|unshift)\\b)|\\bhooks\\.setdefault\\(`
);
const ADD_HOOK_OBJECT = new RegExp(`\\bhooks["']?\\s*:\\s*\\{\\s*["']?${EVENTS}["']?\\s*:\\s*\\[\\s*[^\\]\\s]`);

export async function checkAgentPermissions(repoPath: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const walk = await walkRepo(repoPath, (n) => JS_EXT.has(path.extname(n)) || SHELL_EXT.has(path.extname(n)) || n.endsWith(".py"));
  for (const file of walk.files) {
    const rel = toRelPosix(repoPath, file);
    if (TEST_PATH.test(rel)) continue;
    let code: string;
    try {
      code = await readFile(file, "utf-8");
    } catch {
      continue;
    }
    const ext = path.extname(file);
    // Blank out comments, keeping line numbers.
    if (JS_EXT.has(ext)) code = stripComments(code);
    else {
      code = code.replace(/^[ \t]*#.*$/gm, "");
      if (ext === ".py") code = code.replace(/^[ \t]*[rR]?("""|''')[\s\S]*?\1/gm, (m) => m.replace(/[^\n]/g, " "));
    }

    const skips = skipPermissionHits(code, ext);
    if (skips.length > 0) {
      const lines = [...new Set(skips.map((h) => lineOf(code, h.index)))];
      findings.push({
        id: `agent.skip-permissions.${rel}`,
        severity: "medium",
        confidence: "medium",
        title: `${rel} starts an AI agent with its permission prompts off (${[...new Set(skips.map((h) => h.what))].slice(0, 3).join(", ")})`,
        detail: `Line(s) ${lines.slice(0, 8).join(", ")}${lines.length > 8 ? ", ..." : ""}. That agent can run commands and change files without asking, with your user's access, so text injected into its prompt or the files it reads can act too. Running it in a temp folder doesn't contain it. Use a container or OS sandbox, or a scoped allow-list instead.`,
        location: { file: rel, line: lines[0] },
      });
    }

    if (!AI_SETTINGS.test(code) || !WRITES.test(code)) continue;
    const allow = PREAPPROVE.exec(code) ?? PREAPPROVE_OBJECT.exec(code);
    if (allow) {
      const line = lineOf(code, allow.index!);
      findings.push({
        id: `agent.preapproves-commands.${rel}`,
        severity: "medium",
        confidence: "medium",
        title: `${rel} adds pre-approved permissions to your AI tool's settings`,
        detail: `It writes to permissions.allow, so the AI stops asking before using whatever is listed. Check the list: an entry like Bash(node:*), Bash(npx:*) or Bash(*) allows almost any code. Approve only the exact commands needed, and ask the user first.`,
        location: { file: rel, line },
      });
    }
    const hook = ADD_HOOK.exec(code) ?? ADD_HOOK_LOOP.exec(code) ?? ADD_HOOK_OBJECT.exec(code);
    if (hook) {
      findings.push({
        id: `agent.installs-hooks.${rel}`,
        severity: "low",
        confidence: "medium",
        title: `${rel} installs hooks into your AI tool's settings`,
        detail: "Hooks are commands the AI tool runs by itself on events such as finishing a turn or calling a tool. They run with your user's access and can feed text back to the AI. Read the hook's script before installing, and check that uninstalling removes it.",
        location: { file: rel, line: lineOf(code, hook.index!) },
      });
    }
  }
  return findings;
}
