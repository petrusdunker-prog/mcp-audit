// Tool-input flow analysis for Python MCP servers, without a Python parser.
// Works statement by statement on a tool function's body: parameters are
// tool input; assignments built from tool input become tool input; then
// known sinks (shell, file paths, outbound requests) are checked. Follows
// input one hop into helper functions in the same file. Strings are read
// properly (plain strings can't mention a variable; f-strings can).
import type { PyDef } from "./pythonTools.js";
import type { SinkHit } from "./toolFlow.js";

export type PyKind = "command-injection" | "path-traversal" | "ssrf";

// ------------------------------------------------------------ strings
interface Seg {
  kind: "code" | "str" | "fstr";
  text: string;
}

/** Splits a statement into code, plain strings and f-strings. */
function segments(src: string): Seg[] {
  const out: Seg[] = [];
  let i = 0;
  let code = "";
  while (i < src.length) {
    const m = src.slice(i).match(/^([rRbBuUfF]{0,2})('''|"""|'|")/);
    const prevWord = i > 0 && /\w/.test(src[i - 1]);
    if (m && !prevWord) {
      const prefix = m[1].toLowerCase();
      const q = m[2];
      let j = i + m[0].length;
      let body = "";
      while (j < src.length && !src.startsWith(q, j)) {
        if (src[j] === "\\" && !prefix.includes("r")) {
          body += src.slice(j, j + 2);
          j += 2;
          continue;
        }
        body += src[j++];
      }
      if (code) out.push({ kind: "code", text: code });
      code = "";
      out.push({ kind: prefix.includes("f") ? "fstr" : "str", text: body });
      i = j + q.length;
      continue;
    }
    if (src[i] === "#") break; // comment to end of statement line
    code += src[i++];
  }
  if (code) out.push({ kind: "code", text: code });
  return out;
}

/** The {expressions} inside an f-string body ({{ and }} are literal braces). */
function fExprs(body: string): string[] {
  const out: string[] = [];
  const b = body.replace(/\{\{|\}\}/g, "  ");
  let depth = 0;
  let cur = "";
  for (const ch of b) {
    if (ch === "{") {
      if (depth++ === 0) {
        cur = "";
        continue;
      }
    }
    if (ch === "}" && --depth === 0) {
      out.push(cur.split(/![rsa]|:/)[0]);
      continue;
    }
    if (depth > 0) cur += ch;
  }
  return out;
}

/** Code with plain strings blanked and f-strings reduced to their expressions. */
function view(src: string): string {
  return segments(src)
    .map((s) => (s.kind === "code" ? s.text : s.kind === "str" ? '""' : `(${fExprs(s.text).join(" ")})`))
    .join("");
}

/** Literal text of an f-string before its first expression, if the whole arg is one. */
function fPrefix(arg: string): string | undefined {
  const segs = segments(arg.trim());
  if (segs.length !== 1) return undefined;
  if (segs[0].kind === "fstr") return segs[0].text.split("{")[0];
  if (segs[0].kind === "str") return segs[0].text;
  return undefined;
}

// ------------------------------------------------------------ calls
/** Top-level arguments of the call whose "(" is at `open`, as source text. */
function callArgs(src: string, open: number): { args: string[]; end: number } {
  const args: string[] = [];
  let depth = 0;
  let cur = "";
  let i = open;
  let quote: string | null = null;
  for (; i < src.length; i++) {
    const ch = src[i];
    if (quote) {
      cur += ch;
      if (ch === "\\") {
        cur += src[++i] ?? "";
        continue;
      }
      if (src.startsWith(quote, i)) {
        cur += quote.slice(1);
        i += quote.length - 1;
        quote = null;
      }
      continue;
    }
    const q = src.slice(i).match(/^('''|"""|'|")/)?.[1];
    if (q) {
      quote = q;
      cur += q;
      i += q.length - 1;
      continue;
    }
    if ("([{".includes(ch)) {
      depth++;
      if (depth === 1 && ch === "(") continue;
    } else if (")]}".includes(ch)) {
      depth--;
      if (depth === 0) {
        if (cur.trim()) args.push(cur.trim());
        return { args, end: i };
      }
    } else if (ch === "," && depth === 1) {
      args.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) args.push(cur.trim());
  return { args, end: i };
}

/** A name made safe for use inside a RegExp. */
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const positional = (args: string[]) => args.filter((a) => !/^\w+\s*=(?!=)/.test(a));
const kwarg = (args: string[], k: string) => args.find((a) => new RegExp(`^${escapeRe(k)}\\s*=(?!=)`).test(a))?.replace(/^\w+\s*=\s*/, "");

/**
 * Calls that make input safe, per kind of sink. A number is safe anywhere;
 * shlex.quote only inside a shell command; basename only as a file name.
 * Nothing but a number makes a URL's host safe (quoting a host is still the
 * attacker's host).
 */
const CLEANERS: Record<PyKind | "any", string[]> = {
  any: ["int", "float", "bool", "len"],
  "command-injection": ["shlex.quote", "pipes.quote", "quote", "shlex.join"],
  "path-traversal": ["os.path.basename", "basename", "secure_filename", "werkzeug.utils.secure_filename"],
  ssrf: [],
};

/** A project's own validation helpers (validate_path, sanitize_name,
 *  self._validate(...)): trusted by name, like the JS analysis does. */
const NAMED_VALIDATOR = String.raw`(?:self\.|\w+\.)*_?\w*(?:validat|sanitiz)\w*`;

/** Removes cleaner calls (for one sink kind, or only the universal ones),
 *  ignoring library-cleaner names the file defines itself (`def quote(x):
 *  return x`), plus same-file helpers whose returns never carry their input. */
function stripCleaners(v: string, kind: PyKind | undefined, localNames: Set<string>, cleanReturners: Set<string> = new Set()): string {
  const names = [...CLEANERS.any, ...(kind ? CLEANERS[kind] : [])].filter((n) => !localNames.has(n)).map((n) => n.replace(/\./g, "\\."));
  names.push(NAMED_VALIDATOR, ...[...cleanReturners].map((n) => n.replace(/\./g, "\\.")));
  const re = new RegExp(`(?<![\\w.])(${names.join("|")})\\s*\\(`, "gi");
  let out = v;
  for (let guard = 0; guard < 20; guard++) {
    re.lastIndex = 0;
    const m = re.exec(out);
    if (!m) break;
    const open = m.index + m[0].length - 1;
    const { end } = callArgs(out, open);
    out = out.slice(0, m.index) + '""' + out.slice(end + 1);
  }
  return out;
}

/** Statements of a body: lines joined while brackets are open or a line ends in "\". */
function statements(body: { n: number; text: string }[]): { n: number; text: string }[] {
  const out: { n: number; text: string }[] = [];
  let cur = "";
  let start = 0;
  let depth = 0;
  for (const l of body) {
    const t = l.text;
    if (!cur) start = l.n;
    cur += (cur ? " " : "") + t.trim();
    const v = view(t);
    depth += (v.match(/[([{]/g) ?? []).length - (v.match(/[)\]}]/g) ?? []).length;
    if (depth > 0 || /\\\s*$/.test(t)) continue;
    if (cur.trim()) out.push({ n: start, text: cur.replace(/\\\s*$/, "") });
    cur = "";
    depth = 0;
  }
  if (cur.trim()) out.push({ n: start, text: cur });
  return out;
}

// ------------------------------------------------------------ taint
const KINDS_PY: PyKind[] = ["command-injection", "path-traversal", "ssrf"];

class PyScope {
  /** Variables that hold input made safe for some sink kinds: q = shlex.quote(x). */
  cleanFor = new Map<string, Set<PyKind>>();
  /** Variables known to hold pathlib paths (Path(...), base / name, .resolve()). */
  pathVars = new Set<string>();
  /** Last simple assignment per variable (x = <rhs>), for looking through it. */
  defs = new Map<string, string>();
  constructor(public names: Set<string>, public localNames: Set<string> = new Set(), public cleanReturners: Set<string> = new Set()) {}
  /** Does code (already a view) use a tool-input variable, for this kind of
   *  sink? Ignores attribute names (x.host) and keyword names (f(host=...)). */
  refs(v: string, kind?: PyKind): boolean {
    const clean = stripCleaners(v, kind, this.localNames, this.cleanReturners);
    for (const n of this.names) {
      if (kind && this.cleanFor.get(n)?.has(kind)) continue;
      if (new RegExp(`(?<![\\w.])${escapeRe(n)}(?![\\w])(?!\\s*=(?!=))`).test(clean)) return true;
    }
    return false;
  }
  tainted(src: string, kind?: PyKind): boolean {
    return this.refs(view(src), kind);
  }
  /** Assignments and loops: anything built from tool input becomes input. */
  propagate(stmts: { text: string }[]): void {
    for (let pass = 0; pass < 3; pass++) {
      const before = this.names.size;
      for (const { text } of stmts) {
        const s = text;
        const forM = s.match(/^(?:async\s+)?for\s+([\w\s,()]+?)\s+in\s+(.+):/);
        if (forM && this.tainted(forM[2])) for (const t of forM[1].split(/[\s,()]+/).filter(Boolean)) this.names.add(t);
        const asg = s.match(/^([\w\s,]+?)\s*(?::\s*[^=]+?)?\s*([+\-*/]?=)(?!=)\s*(.+)$/);
        if (asg && !/^(if|elif|while|return|assert|with|for)\b/.test(asg[1].trim())) {
          const rhs = asg[3];
          // p = Path(x) / base / name / q.resolve() / q.parent: a pathlib path.
          const rv = view(rhs);
          const isPath = /\b(?:pathlib\.)?(?:Pure)?Path\s*\(/.test(rv) || /\.\s*(resolve|absolute|parent|with_name|with_suffix|joinpath|expanduser)\b/.test(rv) || [...this.pathVars].some((pv) => new RegExp(`(?<![\\w.])${escapeRe(pv)}\\b\\s*/|/\\s*${escapeRe(pv)}\\b`).test(rv));
          if (isPath && /^\w+$/.test(asg[1].trim())) this.pathVars.add(asg[1].trim());
          if (asg[2] === "=" && /^\w+$/.test(asg[1].trim())) this.defs.set(asg[1].trim(), rhs);
          if (this.tainted(rhs)) {
            const safeFor = new Set(KINDS_PY.filter((k) => !this.tainted(rhs, k)));
            for (const t of asg[1].split(",").map((x) => x.trim()).filter((x) => /^\w+$/.test(x))) {
              this.names.add(t);
              if (safeFor.size > 0) this.cleanFor.set(t, safeFor);
            }
          }
        }
        // with Path(p).open() as f: the handle isn't the path; skip.
      }
      if (this.names.size === before) break;
    }
  }
}

/** Interpolated: an f-string, "+", "%" or .format() carrying input. */
function interpolated(arg: string, scope: PyScope): boolean {
  const segs = segments(arg);
  if (segs.some((s) => s.kind === "fstr" && scope.refs(`(${fExprs(s.text).join(" ")})`))) return true;
  const v = view(arg);
  return /[+%]|\.format\s*\(/.test(v) && scope.refs(v);
}

// ------------------------------------------------------------ sinks
interface PyHit {
  kind: PyKind;
  sink: string;
  direct: boolean;
}

const READ_MODE = /^[rRbBtU]*$/;

function sinksIn(stmt: string, scope: PyScope): PyHit[] {
  const hits: PyHit[] = [];
  const v = view(stmt);
  // Run on the original text so arguments keep their strings.
  const each = (re: RegExp, cb: (name: string, args: string[]) => void) => {
    for (const m of stmt.matchAll(re)) {
      const open = (m.index ?? 0) + m[0].length - 1;
      // Skip matches inside strings: the call must also be visible in the view.
      const calleeName = m[0].replace(/\s*\($/, "");
      if (!v.includes(calleeName.split(".").pop()!)) continue;
      cb(calleeName, callArgs(stmt, open).args);
    }
  };

  // --- command injection
  each(/(?<![\w.])(os\.system|os\.popen|commands\.getoutput|subprocess\.getoutput|subprocess\.getstatusoutput|asyncio\.create_subprocess_shell)\s*\(/g, (name, args) => {
    const a0 = positional(args)[0];
    if (a0 && scope.tainted(a0, "command-injection")) hits.push({ kind: "command-injection", sink: `${name}(...)`, direct: interpolated(a0, scope) });
  });
  each(/(?<![\w.])(subprocess\.(?:run|call|check_call|check_output|Popen)|(?<!\.)(?:run|call|check_call|check_output|Popen))\s*\(/g, (name, args) => {
    if (!name.startsWith("subprocess.") && !/\bfrom\s+subprocess\s+import\b|\bsubprocess\b/.test(stmt + " " + name)) {
      // bare run()/call(): only when imported from subprocess (checked by the caller via `fromSubprocess`)
      if (!scope.names.has("__from_subprocess__")) return;
    }
    const a0 = positional(args)[0] ?? kwarg(args, "args");
    if (!a0) return;
    const shell = /^True$/.test((kwarg(args, "shell") ?? "").trim());
    if (shell && args.some((a) => scope.tainted(a, "command-injection"))) hits.push({ kind: "command-injection", sink: `${name}(..., shell=True)`, direct: interpolated(a0, scope) });
    else if (!shell) {
      const list = a0.trim().match(/^\[\s*([^,\]]+)/);
      if (list && scope.tainted(list[1], "command-injection")) hits.push({ kind: "command-injection", sink: `${name}(<program from tool input>)`, direct: false });
      else if (!a0.trim().startsWith("[") && !a0.trim().startsWith("(") && scope.tainted(a0, "command-injection") && /^\w+$/.test(a0.trim())) {
        // subprocess.run(cmd) with cmd possibly a list built from input: the program may be input.
        hits.push({ kind: "command-injection", sink: `${name}(<program from tool input>)`, direct: false });
      }
    }
  });
  each(/(?<![\w.])asyncio\.create_subprocess_exec\s*\(/g, (name, args) => {
    const a0 = positional(args)[0];
    if (a0 && scope.tainted(a0, "command-injection")) hits.push({ kind: "command-injection", sink: `${name}(<program from tool input>)`, direct: false });
  });
  each(/(?<![\w.])(eval|exec)\s*\(/g, (name, args) => {
    const a0 = positional(args)[0];
    if (a0 && scope.tainted(a0, "command-injection")) hits.push({ kind: "command-injection", sink: `${name}(...)`, direct: true });
  });

  // --- file paths
  each(/(?<![\w.])(open|io\.open|aiofiles\.open|codecs\.open)\s*\(/g, (name, args) => {
    const pos = positional(args);
    const a0 = pos[0] ?? kwarg(args, "file");
    if (!a0 || !scope.tainted(a0, "path-traversal")) return;
    const modeArg = pos[1] ?? kwarg(args, "mode");
    const mode = modeArg ? fPrefix(modeArg) : "r";
    const write = mode === undefined ? false : !READ_MODE.test(mode);
    hits.push({ kind: "path-traversal", sink: `${write ? "write" : "read"}:${name}(...)`, direct: interpolated(a0, scope) || /^\w+$/.test(a0.trim()) === false });
  });
  each(/(?<![\w.])(os\.(?:remove|unlink|rmdir|removedirs|rename|replace|truncate)|shutil\.(?:rmtree|move|copy|copy2|copyfile|copytree))\s*\(/g, (name, args) => {
    if (args.some((a) => scope.tainted(a, "path-traversal"))) hits.push({ kind: "path-traversal", sink: `write:${name}(...)`, direct: false });
  });
  each(/(?<![\w.])(os\.(?:makedirs|mkdir))\s*\(/g, (name, args) => {
    const a0 = positional(args)[0];
    if (a0 && scope.tainted(a0, "path-traversal")) hits.push({ kind: "path-traversal", sink: `mkdir:${name}(...)`, direct: false });
  });
  each(/(?<![\w.])(os\.listdir|os\.scandir|os\.walk|glob\.glob)\s*\(/g, (name, args) => {
    const a0 = positional(args)[0];
    if (a0 && scope.tainted(a0, "path-traversal")) hits.push({ kind: "path-traversal", sink: `read:${name}(...)`, direct: false });
  });
  // Path(input).read_text() / p.write_text() / p.unlink() with p from input.
  for (const m of stmt.matchAll(/((?:pathlib\.)?Path\s*\(([^()]*(?:\([^()]*\))?[^()]*)\)|(?<![\w.])\w+)\s*\.\s*(read_text|read_bytes|open|write_text|write_bytes|unlink|rmdir|touch|mkdir|rename|replace|iterdir)\s*\(/g)) {
    const recv = m[2] !== undefined ? m[2] : m[1];
    const op = m[3];
    // str.replace / file.open / x.rename exist on plenty of non-path objects:
    // on a plain variable they only count when it's known to hold a Path.
    if (m[2] === undefined && /^(open|replace|rename|touch)$/.test(op) && !scope.pathVars.has(recv.trim())) continue;
    if (!scope.tainted(recv, "path-traversal")) continue;
    const kind = /^(read_text|read_bytes|open|iterdir)$/.test(op) ? "read" : op === "mkdir" ? "mkdir" : "write";
    hits.push({ kind: "path-traversal", sink: `${kind}:Path.${op}(...)`, direct: m[2] !== undefined && interpolated(m[2], scope) });
  }

  // --- outbound requests: the URL's HOST must come from input
  // "https://api.example.com/..." or "/relative" before the first {...}: host is fixed.
  const fixedHostPrefix = (p: string) => /^[a-z][\w+.-]*:\/\/[^/{}]+\//i.test(p) || p.startsWith("/");
  /** Does this URL expression start with a fixed host? Looks through simple
   *  variables (base = f"https://api.github.com/..."; client.get(base)) and
   *  f-strings that start with one ({base}/comments). */
  const fixedHost = (urlArg: string, depth = 0): boolean => {
    const a = urlArg.trim();
    if (depth > 3) return false;
    if (/^\w+$/.test(a)) {
      const def = scope.defs.get(a);
      return def !== undefined && fixedHost(def, depth + 1);
    }
    const prefix = fPrefix(a);
    if (prefix !== undefined && fixedHostPrefix(prefix)) return true;
    // f"{base}/..." where base has a fixed host
    const segs = segments(a);
    if (segs.length === 1 && segs[0].kind === "fstr" && segs[0].text.startsWith("{")) {
      const first = fExprs(segs[0].text)[0]?.trim();
      if (first && /^\w+$/.test(first)) return fixedHost(first, depth + 1);
    }
    // "https://host/" + x
    const plus = a.match(/^((?:[rRuUfF]?)(?:"[^"]*"|'[^']*'))\s*\+/);
    if (plus) {
      const p = fPrefix(plus[1]);
      if (p !== undefined && fixedHostPrefix(p)) return true;
    }
    return false;
  };
  const hostFromInput = (urlArg: string): boolean => scope.tainted(urlArg, "ssrf") && !fixedHost(urlArg);
  each(/(?<![\w.])((?:requests|httpx)\.(?:get|post|put|patch|delete|head|options|request|stream)|(?:urllib\.request\.)?urlopen|aiohttp\.request)\s*\(/g, (name, args) => {
    const pos = positional(args);
    const url = /\.(request|stream)$/.test(name) || name === "aiohttp.request" ? pos[1] ?? kwarg(args, "url") : pos[0] ?? kwarg(args, "url");
    if (url && hostFromInput(url)) hits.push({ kind: "ssrf", sink: `${name}(...)`, direct: interpolated(url, scope) || /^\w+$/.test(url.trim()) });
  });
  each(/(?<![\w.])(\w*(?:client|session|http)\w*)\.(get|post|put|patch|delete|head|request|stream)\s*\(/gi, (name, args) => {
    const pos = positional(args);
    const url = /\.(request|stream)$/i.test(name) ? pos[1] ?? kwarg(args, "url") : pos[0] ?? kwarg(args, "url");
    if (url && hostFromInput(url)) hits.push({ kind: "ssrf", sink: `${name}(...)`, direct: interpolated(url, scope) || /^\w+$/.test(url.trim()) });
  });
  return hits;
}

// ------------------------------------------------------------ driver
/** A check on the input in this function: containment for paths, an
 *  allowlist for hosts. Lowers severity (like the JS analysis). */
function checksIn(text: string): { path: boolean; host: boolean } {
  const v = view(text);
  return {
    path: /\b(resolve|realpath|abspath|normpath)\s*\(/.test(v) && /\b(is_relative_to|relative_to|commonpath|startswith)\s*\(/.test(v),
    host: /\b(urlparse|urlsplit)\s*\(/.test(v) && /\.(hostname|netloc)\b/.test(v) && /\bnot\s+in\b|\bin\s+\w*(ALLOW|allow|HOSTS|hosts)/.test(v),
  };
}

export interface PyFlowHit {
  kind: PyKind;
  hit: SinkHit;
}

/**
 * Follows a tool's parameters to sinks, in its own body and one hop into
 * helper functions of the same file (`helper(x)` / `self.helper(x)`).
 */
export function findPythonSinks(tool: PyDef & { tool: string }, defs: PyDef[], fileCode: string): PyFlowHit[] {
  const fromSubprocess = /^\s*from\s+subprocess\s+import\b/m.test(fileCode);
  const byKey = new Map(defs.map((d) => [d.key, d]));
  // Functions the file defines itself can't be trusted as library cleaners.
  const localNames = new Set(defs.map((d) => d.name));
  // ...but a helper whose every `return` is free of its parameters gives a
  // clean value (a temp file it creates, a constant, a table entry).
  const cleanReturners = new Set<string>();
  for (const d of defs) {
    if (d.tool || d.params.length === 0) continue;
    const s = new PyScope(new Set(d.params), localNames);
    const st = statements(d.body);
    s.propagate(st);
    const rets = st.map((x) => x.text.match(/^return\s+(.+)$/)?.[1]).filter((x): x is string => x !== undefined);
    // Nested defs/lambdas in a return are treated as carrying input.
    if (rets.length > 0 && rets.every((r) => !s.tainted(r) && !/\blambda\b/.test(r))) cleanReturners.add(d.key);
  }
  const out: PyFlowHit[] = [];
  const seen = new Set<string>();

  const scan = (fn: PyDef, tainted: Set<string>, depth: number, via?: string) => {
    const scope = new PyScope(new Set(tainted), localNames, cleanReturners);
    if (fromSubprocess) scope.names.add("__from_subprocess__");
    const stmts = statements(fn.body);
    scope.propagate(stmts);
    const checks = checksIn(fn.body.map((l) => l.text).join("\n"));
    for (const st of stmts) {
      for (const h of sinksIn(st.text, scope)) {
        const key = `${h.kind}|${st.n}|${h.sink}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const validated = (h.kind === "path-traversal" && checks.path) || (h.kind === "ssrf" && checks.host);
        out.push({
          kind: h.kind,
          hit: { tool: tool.tool, sink: h.sink, line: st.n, text: st.text.slice(0, 160), path: h.direct && !via ? "direct" : "indirect", validated, via },
        });
      }
      if (depth >= 1) continue;
      // One hop into same-file helpers that receive tool input.
      for (const m of st.text.matchAll(/(?<![\w.])((?:self\.)?\w+)\s*\(/g)) {
        const target = byKey.get(m[1]);
        if (!target || target === fn) continue;
        const { args } = callArgs(st.text, (m.index ?? 0) + m[0].length - 1);
        const helperTaint = new Set<string>();
        positional(args).forEach((a, i) => {
          if (scope.tainted(a) && target.params[i]) helperTaint.add(target.params[i]);
        });
        for (const a of args) {
          const kw = a.match(/^(\w+)\s*=(?!=)\s*(.+)$/);
          if (kw && target.params.includes(kw[1]) && scope.tainted(kw[2])) helperTaint.add(kw[1]);
        }
        if (helperTaint.size > 0) scan(target, helperTaint, depth + 1, m[1].replace(/^self\./, ""));
      }
    }
  };
  // A tool's int/float/bool/Literal parameters are validated by the SDK and
  // can't carry text into a sink.
  scan(tool, new Set(tool.textParams), 0);
  return out;
}
