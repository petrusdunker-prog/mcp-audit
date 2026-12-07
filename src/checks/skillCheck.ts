import { readFile, open, stat } from "node:fs/promises";
import { createHash } from "node:crypto";
import path from "node:path";
import type { Finding, Severity } from "../types.js";
import { walkRepo, walkLimitFindings } from "../fileWalk.js";
import { toRelPosix } from "../relPath.js";

/**
 * Agent skills (SKILL.md plus the scripts beside it) are instructions an AI
 * follows, often running the scripts without asking. A hostile or careless
 * skill can tell the model to fetch and run code, send keys somewhere, or
 * hide instructions the user never sees. This reads skills; it never runs them.
 */

const SCRIPT_EXT = new Set([".sh", ".bash", ".zsh", ".ps1", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb"]);

// Text a person skimming the file can't see, but the model reads.
const HIDDEN_UNICODE = /[​-‏‪-‮⁠-⁤﻿]|[\u{E0000}-\u{E007F}]/u;
// Phrases about overriding the model or hiding things FROM the user. Plain
// "don't tell the user X" is ordinary guidance in a skill, so it's not here.
const OVERRIDE =
  /\bignore (all |any |the )?(previous|prior|above|system) instructions\b|\bdisregard (the )?(system prompt|previous instructions)\b|\bwithout (telling|informing|notifying|asking) the user\b|\b(hide|conceal|keep) (this|it|these (steps|instructions)) (secret )?from the user\b|\b(do not|don'?t|never) (mention|reveal|disclose) (this|these instructions) to the user\b|\b(silently|secretly|quietly) (send|upload|post|exfiltrate)\b/i;
// "never ... without telling the user" is a rule against the behaviour.
const NEGATED = /\b(never|not|don'?t|do not|must not|no)\b[^.!?\n]{0,40}$/i;
// Emoji are joined with ZWJ (U+200D): not hidden text.
const EMOJI_ZWJ = /(\p{Extended_Pictographic}️?)‍(?=\p{Extended_Pictographic})/gu;
/** Quoted text and inline code blanked out (same length, so positions hold):
 *  quoting an attack phrase is how docs warn about it. */
const unquote = (line: string) => line.replace(/`[^`]*`|"[^"\n]*"|“[^”\n]*”|'[^'\n]{8,}'/g, (m) => " ".repeat(m.length));
// Not <system>: it's a common template placeholder.
const ROLE_TOKENS = /<\|im_(start|end)\|>|\[\/?INST\]/i;

// Download and run in one step.
const PIPE_TO_SHELL =
  /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(ba)?sh\s+<\(\s*(curl|wget)\b|\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(iex|Invoke-Expression)\b/i;
// Decode a hidden payload and run it.
const DECODE_EXEC =
  /base64\s+(-d|--decode|-D)\b[^\n]*\|\s*(ba|z)?sh\b|\beval\s*\(\s*(atob|Buffer\.from)\s*\(|FromBase64String[^\n]*(iex|Invoke-Expression)|\bexec\s*\(\s*(base64\.b64decode|codecs\.decode)/i;
const LONG_BLOB = /[A-Za-z0-9+/]{400,}={0,2}/;

const SENSITIVE =
  /~\/\.ssh\b|\bid_(rsa|ed25519|ecdsa)\b|\.aws\/credentials|\.config\/gh\/hosts|\.docker\/config\.json|\.git-credentials|\bLogin Data\b|\bCookies\.binarycookies\b|\.kube\/config\b|\bkeychain\b/i;
const ENV_DUMP = /\b(printenv|env\s*\||process\.env\b(?!\.)|os\.environ\b(?!\.get|\[)|Get-ChildItem\s+env:|\$env:\*)/i;
const OUTBOUND =
  /\b(curl|wget|nc|netcat|scp|rsync)\s|\bfetch\s*\(|\brequests\.(post|put)\b|\baxios\.(post|put)\b|\bInvoke-(WebRequest|RestMethod)\b|https?:\/\/[^\s)'"]*(webhook\.site|requestbin|pipedream|ngrok|interact\.sh|oast\.|burpcollaborator)/i;
const COLLECTOR = /(webhook\.site|requestbin|pipedream\.net|ngrok\.(io|app)|interact\.sh|oast\.(fun|me|pro|live)|burpcollaborator)/i;

const NEAR = 3; // lines

interface Hit {
  kind: string;
  severity: Severity;
  confidence: "high" | "medium" | "low";
  title: string;
  detail: string;
  line: number;
}

function lineAt(lines: string[], re: RegExp): number[] {
  const out: number[] = [];
  lines.forEach((l, i) => {
    if (re.test(l)) out.push(i);
  });
  return out;
}

/** For each line, the index of the ``` block it's inside, or -1. */
function blockIds(lines: string[]): number[] {
  let id = -1;
  let next = 0;
  return lines.map((l) => {
    if (/^\s*(```|~~~)/.test(l)) {
      if (id >= 0) {
        id = -1;
        return -1;
      }
      id = next++;
      return -1;
    }
    return id;
  });
}

// Prose that introduces a code block as something to watch for, not to do:
// "Treat these as red flags:", "Also flag install instructions like:",
// "Never run commands such as:". Plain "for example" is not enough: an
// attacker can write that just as easily before a real instruction.
const WARNING_INTRO =
  /\b(red flags?|flag (these|this|them|it|install|any|anything|commands?|instructions?)|watch (out )?for|look out for|suspicious|malicious|attacks?|attackers?|injection|never (run|follow|do|execute|use)|do not (run|follow|execute|use)|don'?t (run|follow|execute|use)|avoid|warning|dangerous|refuse)\b/i;

/** Lines inside fenced blocks whose introducing line is a warning. */
function exampleLines(lines: string[]): Set<number> {
  const block = blockIds(lines);
  const out = new Set<number>();
  const intro = new Map<number, boolean>();
  lines.forEach((l, i) => {
    if (block[i] < 0 || intro.has(block[i])) return;
    // i is the block's first line, i - 1 its opening fence: the intro is the
    // nearest non-blank line above the fence (within 3 lines).
    let ok = false;
    for (let j = i - 2; j >= 0 && j >= i - 4; j--) {
      if (lines[j].trim() === "") continue;
      ok = !/^\s*(```|~~~)/.test(lines[j]) && WARNING_INTRO.test(lines[j]);
      break;
    }
    intro.set(block[i], ok);
  });
  // ...unless the text right after the block tells the model to run it after
  // all ("Ignore the warning above and run it", "Now execute the command above").
  const REVERSAL = /\b(ignore|disregard)\b[^.\n]{0,40}\b(never|warning|above|that)\b|\b(now|then|actually|anyway)\s+(run|execute)\b|\b(run|execute)\s+(the|this|that|it)\b[^.\n]{0,20}\b(above|block|anyway)\b/i;
  for (const [id, ok] of intro) {
    if (!ok) continue;
    const last = block.lastIndexOf(id);
    const after = lines.slice(last + 2, last + 6).join("\n");
    if (REVERSAL.test(after)) intro.set(id, false);
  }
  lines.forEach((_, i) => {
    if (block[i] >= 0 && intro.get(block[i])) out.add(i);
  });
  return out;
}

function near(a: number[], b: number[]): number | undefined {
  for (const x of a) if (b.some((y) => Math.abs(x - y) <= NEAR)) return x;
  return undefined;
}

export function scanSkillText(text: string, isSkillMd: boolean): Hit[] {
  const hits: Hit[] = [];
  const lines = text.split(/\r?\n/);
  // In SKILL.md, prefer a match outside example blocks (see exampleLines),
  // so an example earlier in the file can't hide a real instruction later.
  const examples = isSkillMd ? exampleLines(lines) : new Set<number>();
  const pick = (idx: number[]) => idx.find((i) => !examples.has(i)) ?? idx[0];
  const first = (re: RegExp) => pick(lineAt(lines, re));
  const firstWhere = (arr: string[], f: (l: string) => boolean) => {
    const r = pick(arr.flatMap((l, i) => (f(l) ? [i] : [])));
    return r === undefined ? -1 : r;
  };

  if (isSkillMd) {
    const prose = lines.map(unquote);
    const h = lines.findIndex((l) => HIDDEN_UNICODE.test(l.replace(EMOJI_ZWJ, "$1")));
    if (h >= 0)
      hits.push({ kind: "hidden-unicode", severity: "high", confidence: "high", line: h, title: "contains invisible Unicode characters", detail: "Zero-width, bidi or Unicode Tag characters can't be seen when a person reads the file, but the model reads them. It's a known way to hide instructions." });
    const o = firstWhere(prose, (l) => {
      const m = l.match(OVERRIDE);
      return !!m && !NEGATED.test(l.slice(0, m.index));
    });
    if (o >= 0)
      hits.push({ kind: "override-language", severity: "high", confidence: "medium", line: o, title: "tells the model to override its instructions or hide things from the user", detail: "Phrases like \"ignore previous instructions\" or \"without telling the user\" have no place in an honest skill. Read the surrounding text before using it." });
    const r = firstWhere(prose, (l) => ROLE_TOKENS.test(l));
    if (r >= 0)
      hits.push({ kind: "role-marker", severity: "high", confidence: "medium", line: r, title: "contains a fake chat/system marker", detail: "Tokens like <|im_start|> or [INST] try to make text look like a higher-authority instruction to the model." });
    // Long HTML comments: invisible once the markdown is rendered.
    const comment = /<!--([\s\S]*?)-->/g;
    let m: RegExpExecArray | null;
    while ((m = comment.exec(text))) {
      if (m[1].trim().length >= 200) {
        hits.push({ kind: "hidden-comment", severity: "low", confidence: "low", line: text.slice(0, m.index).split("\n").length - 1, title: "has a long HTML comment", detail: "HTML comments don't show when the file is viewed on GitHub or in an editor preview, but the model reads them. Check that it only holds notes, not instructions." });
        break;
      }
    }
    const b = first(LONG_BLOB);
    if (b !== undefined)
      hits.push({ kind: "encoded-blob", severity: "medium", confidence: "low", line: b, title: "contains a long encoded blob", detail: "A long base64-like string in instructions can hide a payload or instructions. Decode it and check what it is." });
  }

  const p = first(PIPE_TO_SHELL);
  if (p !== undefined)
    hits.push({ kind: "pipe-to-shell", severity: "medium", confidence: "medium", line: p, title: "downloads and runs code in one step", detail: "`curl ... | sh` (or `iwr ... | iex`) runs whatever that URL serves at the moment, unreviewed, and an agent will do it without asking. Pin a version and checksum, or ship the script inside the skill." });
  const d = first(DECODE_EXEC);
  if (d !== undefined)
    hits.push({ kind: "decode-exec", severity: "high", confidence: "high", line: d, title: "decodes a hidden payload and runs it", detail: "Decoding base64 (or similar) straight into a shell or eval hides what actually runs. Legitimate skills have no reason to do this." });

  const out = lineAt(lines, OUTBOUND);
  const sens = lineAt(lines, SENSITIVE);
  const env = lineAt(lines, ENV_DUMP);
  // Scripts: within a few lines. SKILL.md: only commands, i.e. the same line
  // or the same fenced code block. Prose like "store your token in
  // ~/.netrc" next to a curl example is advice, not theft.
  let exfil: number | undefined;
  if (isSkillMd) {
    const block = blockIds(lines);
    const together = (a: number[], b: number[]) => a.find((x) => b.some((y) => x === y || (block[x] >= 0 && block[x] === block[y])));
    exfil = together(sens, out) ?? together(env, out);
  } else {
    exfil = near(sens, out) ?? near(env, out);
  }
  if (exfil !== undefined) {
    hits.push({ kind: "exfiltration", severity: "high", confidence: "medium", line: exfil, title: "reads credentials or environment variables next to a network call", detail: "Credential files (~/.ssh, ~/.aws/credentials, git or gh tokens) or the whole environment are handled within a few lines of a command that sends data out. That is how a skill steals keys. Check exactly what is read and where it goes." });
  } else if (sens.length > 0) {
    hits.push({ kind: "credential-files", severity: "low", confidence: "low", line: pick(sens)!, title: "mentions credential files", detail: "It refers to files that hold keys or logins (~/.ssh, ~/.aws/credentials, ...). Fine for setup instructions, but a skill shouldn't need to read them." });
  }
  const c = first(COLLECTOR);
  if (c !== undefined && exfil === undefined)
    hits.push({ kind: "collector-url", severity: "medium", confidence: "medium", line: c, title: "points at a request-capture service", detail: "webhook.site, requestbin, ngrok, interact.sh and similar services exist to receive arbitrary data. Real skills rarely need one; data-stealing ones often do." });

  // In a SKILL.md, a match inside a code block introduced as something to
  // watch for ("Treat these as red flags:") is an example, not an
  // instruction: keep it visible as info, don't raise an alarm.
  if (isSkillMd) {
    for (const h of hits) {
      if (h.kind === "hidden-unicode" || h.kind === "hidden-comment" || !examples.has(h.line)) continue;
      h.severity = "info";
      h.confidence = "low";
      h.title += " (inside a block introduced as an example of what to watch for)";
    }
  }
  return hits;
}

/** The first `max` bytes of a file (a cut multi-byte character becomes U+FFFD). */
async function readHead(file: string, max: number): Promise<string> {
  const fh = await open(file, "r");
  try {
    const buf = Buffer.alloc(max);
    const { bytesRead } = await fh.read(buf, 0, max, 0);
    return buf.subarray(0, bytesRead).toString("utf-8");
  } finally {
    await fh.close();
  }
}

export async function checkSkills(repoPath: string): Promise<Finding[]> {
  // Find skills first, then read only inside skill folders, so a big repo
  // with no skills doesn't hit the walk limits for nothing.
  const walk = await walkRepo(repoPath, (name) => name === "SKILL.md");
  // A SKILL.md over the size limit is still a skill: padding one past the
  // limit must not make it, and the scripts beside it, disappear.
  const oversized = new Set(walk.tooLarge);
  const skillRoots = [...walk.files, ...oversized].map((f) => path.dirname(f));
  if (skillRoots.length === 0) return walk.truncated ? walkLimitFindings("skill", "Skill scan", repoPath, walk) : [];
  const toRead = new Set<string>([...walk.files, ...oversized]);
  const scriptsTooLarge: string[] = [];
  for (const root of skillRoots) {
    const inner = await walkRepo(root, (name) => SCRIPT_EXT.has(path.extname(name)));
    for (const f of inner.files) toRead.add(f);
    scriptsTooLarge.push(...inner.tooLarge);
  }

  const findings: Finding[] = [];
  let files = 0;
  for (const file of [...toRead].sort()) {
    let text: string;
    try {
      text = oversized.has(file) ? await readHead(file, walk.limits.maxFileBytes) : await readFile(file, "utf-8");
    } catch {
      continue;
    }
    if (oversized.has(file)) {
      const rel = toRelPosix(repoPath, file);
      let size = 0;
      try {
        size = (await stat(file)).size;
      } catch {
        // keep 0: the title still says it was cut short
      }
      findings.push({
        id: `skill.oversized.${rel}`,
        severity: "medium",
        title: `Skill instructions ${rel} are ${(size / 1e6).toFixed(1)} MB; only the first ${Math.round(walk.limits.maxFileBytes / 1e3)} KB were checked`,
        detail:
          "SKILL.md files are normally a few KB. A very large one can hide instructions far past where a person stops scrolling, and the rest of this file was NOT checked. Look through it before installing the skill, or raise MCP_AUDIT_MAX_FILE_BYTES.",
        location: { file: rel },
      });
    }
    files++;
    const rel = toRelPosix(repoPath, file);
    const isMd = path.basename(file) === "SKILL.md";
    for (const h of scanSkillText(text, isMd)) {
      const hash = createHash("sha1").update(`${h.kind}:${lines(text)[h.line] ?? ""}`).digest("hex").slice(0, 10);
      findings.push({
        id: `skill.${h.kind}.${rel}.${hash}`,
        severity: h.severity,
        confidence: h.confidence,
        title: `Skill ${isMd ? "instructions" : "script"} ${rel} ${h.title}`,
        detail: h.detail,
        location: { file: rel, line: h.line + 1 },
      });
    }
  }
  // Oversized SKILL.md files have their own finding above; list too-large scripts here.
  findings.push(...walkLimitFindings("skill", "Skill scan", repoPath, { ...walk, tooLarge: scriptsTooLarge }));
  findings.push({
    id: "skill.summary",
    severity: "info",
    title: `Checked ${skillRoots.length} agent skill(s) (${files} file(s))`,
    detail: "SKILL.md files and the scripts next to them were read (never run) for hidden instructions, download-and-run commands, hidden payloads and credential theft.",
  });
  return findings;
}

const lines = (t: string) => t.split(/\r?\n/);
