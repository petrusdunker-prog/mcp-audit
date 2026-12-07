// Tool-input flow analysis for Go MCP servers, without a Go parser.
// Covers both common SDKs:
//  - github.com/mark3labs/mcp-go: handlers take (ctx, req mcp.CallToolRequest)
//    and read input with req.RequireString("x"), req.GetString("x", d),
//    req.GetArguments()["x"], req.Params.Arguments, req.BindArguments(&v)
//  - github.com/modelcontextprotocol/go-sdk: handlers take
//    (ctx, req *mcp.CallToolRequest, args In) with input in the typed args.
// Same approach as the Python reader: statements, taint by assignment, then
// known sinks (shell, file paths, outbound requests), one hop into helpers.
import type { SinkHit } from "./toolFlow.js";

export type GoKind = "command-injection" | "path-traversal" | "ssrf";

// ------------------------------------------------------------ strings
interface Seg {
  kind: "code" | "str";
  text: string;
}
function segments(src: string): Seg[] {
  const out: Seg[] = [];
  let code = "";
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    if (ch === "/" && src[i + 1] === "/") break;
    if (ch === '"' || ch === "`" || ch === "'") {
      let j = i + 1;
      let body = "";
      while (j < src.length && src[j] !== ch) {
        if (src[j] === "\\" && ch !== "`") {
          body += src.slice(j, j + 2);
          j += 2;
          continue;
        }
        body += src[j++];
      }
      if (code) out.push({ kind: "code", text: code });
      code = "";
      out.push({ kind: "str", text: body });
      i = j + 1;
      continue;
    }
    code += src[i++];
  }
  if (code) out.push({ kind: "code", text: code });
  return out;
}
const view = (src: string) => segments(src).map((s) => (s.kind === "code" ? s.text : '""')).join("");
/** The literal a whole argument is, or the literal it starts with. */
function literalPrefix(arg: string): string | undefined {
  const segs = segments(arg.trim());
  if (segs[0]?.kind === "str") return segs[0].text;
  // fmt.Sprintf("https://host/%s", x): the format string's start
  const m = arg.trim().match(/^fmt\.Sprintf\s*\(/);
  if (m) {
    const inner = segments(arg.trim().slice(m[0].length));
    if (inner[0]?.kind === "str") return inner[0].text.split("%")[0];
  }
  return undefined;
}

function callArgs(src: string, open: number): { args: string[]; end: number } {
  const args: string[] = [];
  let depth = 0;
  let cur = "";
  let quote: string | null = null;
  let i = open;
  for (; i < src.length; i++) {
    const ch = src[i];
    if (quote) {
      cur += ch;
      if (ch === "\\" && quote !== "`") {
        cur += src[++i] ?? "";
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "`" || ch === "'") {
      quote = ch;
      cur += ch;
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

/** Calls that make input safe, per sink kind (see the Python reader): a
 *  number anywhere; shell quoting / query escaping only in a command;
 *  filepath.Base only as a file name; nothing else for a URL's host. */
const CLEANER_NAMES: Record<GoKind | "any", string> = {
  any: "strconv\\.Atoi|strconv\\.ParseInt|strconv\\.ParseUint|strconv\\.ParseFloat|strconv\\.ParseBool|len",
  "command-injection": "shellescape\\.Quote|url\\.QueryEscape",
  "path-traversal": "filepath\\.Base|path\\.Base",
  ssrf: "",
};
/** A project's own validation helpers (fs.validatePath, sanitizeName) are
 *  trusted by name, like the JS analysis does; securejoin.SecureJoin and
 *  os.Root-style OpenInRoot confine paths by design. */
const NAMED_VALIDATOR = String.raw`(?:\w+\.)*\w*(?:[vV]alidat|[sS]anitiz)\w*|securejoin\.SecureJoin\w*|filepath\.Localize`;
function stripCleaners(v: string, kind?: GoKind): string {
  const names = [CLEANER_NAMES.any, kind ? CLEANER_NAMES[kind] : "", NAMED_VALIDATOR].filter(Boolean).join("|");
  const CLEANERS = new RegExp(`(?<![\\w.])(${names})\\s*\\(`, "g");
  let out = v;
  for (let g = 0; g < 20; g++) {
    CLEANERS.lastIndex = 0;
    const m = CLEANERS.exec(out);
    if (!m) break;
    const { end } = callArgs(out, m.index + m[0].length - 1);
    out = out.slice(0, m.index) + '""' + out.slice(end + 1);
  }
  return out;
}

// ------------------------------------------------------------ functions
export interface GoFunc {
  name: string;
  params: { name: string; type: string }[];
  /** Body statements with 1-based line numbers. */
  stmts: { n: number; text: string }[];
  line: number;
}

/** Splits a parameter list "ctx context.Context, req mcp.CallToolRequest, a, b string". */
function parseParams(list: string): { name: string; type: string }[] {
  const parts = callArgs(`(${list})`, 0).args;
  const out: { name: string; type: string }[] = [];
  let pending: string[] = [];
  for (const p of parts) {
    const m = p.match(/^(\w+)\s+(.+)$/);
    if (m) {
      for (const n of pending) out.push({ name: n, type: m[2] });
      pending = [];
      out.push({ name: m[1], type: m[2] });
    } else if (/^\w+$/.test(p)) pending.push(p);
  }
  return out;
}

function bodyStatements(lines: string[], from: number, to: number): { n: number; text: string }[] {
  const out: { n: number; text: string }[] = [];
  let cur = "";
  let start = from;
  let depth = 0;
  for (let i = from; i <= to; i++) {
    const t = lines[i];
    if (!cur) start = i;
    cur += (cur ? " " : "") + t.trim();
    const v = view(t);
    depth += (v.match(/\(/g) ?? []).length - (v.match(/\)/g) ?? []).length;
    if (depth > 0 || /[,+]\s*$/.test(view(t).trim())) continue;
    if (cur.trim()) out.push({ n: start + 1, text: cur });
    cur = "";
    depth = 0;
  }
  if (cur.trim()) out.push({ n: start + 1, text: cur });
  return out;
}

/** Every func in a file: declarations, methods, and func literals (closures
 *  passed to AddTool). Literals get the name "(func literal @line)". */
export function parseGoFuncs(code: string): GoFunc[] {
  const lines = code.split(/\r?\n/);
  const funcs: GoFunc[] = [];
  // func name(, func (r *T) name(, or a literal func( — a receiver only
  // counts when a name follows it, so a literal's params aren't taken for one.
  const re = /\bfunc\s*(?:\([^)]*\)\s*(?=\w))?(\w+)?\s*\(/g;
  const flat = lines.join("\n");
  const lineAt = (idx: number) => flat.slice(0, idx).split("\n").length - 1;
  for (const m of flat.matchAll(re)) {
    const open = (m.index ?? 0) + m[0].length - 1;
    const { args, end } = callArgs(flat, open);
    // Skip to the body's "{" (after any return types).
    let j = end + 1;
    let depth = 0;
    while (j < flat.length) {
      const c = flat[j];
      if (c === "(") depth++;
      else if (c === ")") depth--;
      else if (c === "{" && depth === 0) break;
      else if (c === "\n" && depth === 0 && !/[,(]\s*$/.test(flat.slice(end + 1, j))) {
        j = -1; // a func type, not a definition
        break;
      }
      j++;
    }
    if (j < 0 || j >= flat.length) continue;
    // The body ends where its braces balance, counted line by line on
    // string-blanked text (so braces inside strings don't count).
    const startLine = lineAt(j);
    const bodyLines = flat.slice(j + 1).split("\n");
    let bl = 0;
    let bd = 1;
    let endLine = startLine;
    for (; bl < bodyLines.length; bl++) {
      const lv = view(bodyLines[bl]);
      for (const c of lv) {
        if (c === "{") bd++;
        else if (c === "}") bd--;
      }
      if (bd <= 0) {
        endLine = startLine + bl;
        break;
      }
    }
    funcs.push({
      name: m[1] ?? `(func literal @${lineAt(m.index ?? 0) + 1})`,
      params: parseParams(args.join(", ")),
      stmts: bodyStatements(lines, startLine + 1, Math.max(startLine + 1, endLine)),
      line: lineAt(m.index ?? 0) + 1,
    });
  }
  return funcs;
}

const isToolHandler = (f: GoFunc) => f.params.some((p) => /\bCallToolRequest\b/.test(p.type));

/** Tool names and descriptions: mcp.NewTool("x", mcp.WithDescription("...")) and
 *  &mcp.Tool{Name: "x", Description: "..."}; plus which handler each uses. */
export function goToolMeta(code: string): { name: string; description?: string; line: number; handler?: string }[] {
  const out: { name: string; description?: string; line: number; handler?: string }[] = [];
  const lineAt = (idx: number) => code.slice(0, idx).split("\n").length;
  const varToTool = new Map<string, number>();
  for (const m of code.matchAll(/(?:(\w+)\s*:?=\s*)?mcp\.NewTool\s*\(/g)) {
    const { args } = callArgs(code, (m.index ?? 0) + m[0].length - 1);
    const name = segments(args[0] ?? "")[0]?.kind === "str" ? segments(args[0])[0].text : undefined;
    if (!name) continue;
    const descArg = args.find((a) => /^mcp\.WithDescription\s*\(/.test(a));
    const description = descArg ? segments(descArg).filter((s) => s.kind === "str").map((s) => s.text).join("") : undefined;
    out.push({ name, description, line: lineAt(m.index ?? 0) });
    if (m[1]) varToTool.set(m[1], out.length - 1);
  }
  for (const m of code.matchAll(/&?mcp\.Tool\s*\{/g)) {
    const { args } = callArgs(code.replace(/\{/g, "(").replace(/\}/g, ")"), (m.index ?? 0) + m[0].length - 1);
    const field = (k: string) => {
      const a = args.find((x) => new RegExp(`^${k}\\s*:`).test(x));
      return a ? segments(a.replace(/^\w+\s*:\s*/, "")).filter((s) => s.kind === "str").map((s) => s.text).join("") || undefined : undefined;
    };
    const name = field("Name");
    if (name) out.push({ name, description: field("Description"), line: lineAt(m.index ?? 0) });
  }
  // s.AddTool(toolVar, handler) / s.AddTool(mcp.NewTool("x", ...), handler) / mcp.AddTool(srv, &mcp.Tool{...}, handler)
  for (const m of code.matchAll(/\bAddTool\s*\(/g)) {
    const open = (m.index ?? 0) + m[0].length - 1;
    const { args, end } = callArgs(code, open);
    const last = args[args.length - 1] ?? "";
    let handler = last.match(/^(\w+)$/)?.[1];
    // An inline func literal: named like parseGoFuncs names literals.
    if (!handler && /^func\s*\(/.test(last)) {
      const at = code.lastIndexOf(last.slice(0, 40), end);
      if (at >= 0) handler = `(func literal @${lineAt(at)})`;
    }
    if (!handler) continue;
    const toolArg = args.length >= 3 ? args[1] : args[0];
    const idx = varToTool.get(toolArg?.trim() ?? "");
    const inline = toolArg?.match(/["`]([^"`]+)["`]/)?.[1];
    const t = idx !== undefined ? out[idx] : out.find((x) => x.name === inline);
    if (t) t.handler = handler;
  }
  return out;
}

// ------------------------------------------------------------ taint + sinks
const KINDS_GO: GoKind[] = ["command-injection", "path-traversal", "ssrf"];

class GoScope {
  /** Variables holding input made safe for some sink kinds: q := shellescape.Quote(x). */
  cleanFor = new Map<string, Set<GoKind>>();
  constructor(public names: Set<string>, public req?: string) {}
  refs(v: string, kind?: GoKind): boolean {
    const c = stripCleaners(v, kind);
    if (this.req && /^\w+$/.test(this.req) && new RegExp(`\\b${this.req}\\.(RequireString|GetString|RequireInt|GetInt|RequireFloat|GetFloat|GetArguments|GetRawArguments|Params\\.Arguments|RequireStringSlice|GetStringSlice)\\b`).test(c)) return true;
    for (const n of this.names) {
      if (kind && this.cleanFor.get(n)?.has(kind)) continue;
      if (!/^\w+$/.test(n)) continue; // only identifiers can be variables
      if (new RegExp(`(?<![\\w.])${n}(?![\\w])`).test(c)) return true;
    }
    return false;
  }
  tainted(src: string, kind?: GoKind): boolean {
    return this.refs(view(src), kind);
  }
  propagate(stmts: { text: string }[]): void {
    for (let pass = 0; pass < 3; pass++) {
      const before = this.names.size;
      for (const { text } of stmts) {
        const s = text.replace(/^(if|for|switch)\s+/, "");
        const asg = s.match(/^(?:var\s+)?([\w\s,]+?)\s*(?:\s[\w.*[\]]+)?\s*(:=|=|\+=)\s*(.+?)(?:;|\s*\{)?$/);
        if (asg && this.tainted(asg[3])) {
          const safeFor = new Set(KINDS_GO.filter((k) => !this.tainted(asg[3], k)));
          for (const t of asg[1].split(",").map((x) => x.trim()).filter((x) => /^\w+$/.test(x) && x !== "_" && x !== "err")) {
            this.names.add(t);
            if (safeFor.size > 0) this.cleanFor.set(t, safeFor);
          }
        }
        // req.BindArguments(&v) / json.Unmarshal(raw, &v)
        const bind = s.match(/\b(?:BindArguments|Unmarshal)\s*\(([^)]*)\)/);
        if (bind && (this.tainted(bind[1]) || /BindArguments/.test(s))) for (const t of bind[1].matchAll(/&(\w+)/g)) this.names.add(t[1]);
        // for _, x := range input
        const rng = s.match(/^([\w\s,]+?)\s*:=\s*range\s+(.+?)\s*\{?$/);
        if (rng && this.tainted(rng[2])) for (const t of rng[1].split(",").map((x) => x.trim()).filter((x) => /^\w+$/.test(x) && x !== "_")) this.names.add(t);
      }
      if (this.names.size === before) break;
    }
  }
}

const SHELLS = /^"(?:\/bin\/|\/usr\/bin\/)?(?:sh|bash|zsh|cmd|cmd\.exe|powershell|pwsh)"$/;

function interpolated(arg: string, scope: GoScope): boolean {
  const v = view(arg);
  return (/^fmt\.Sprintf\s*\(/.test(arg.trim()) || /\+/.test(v) || /strings\.Join\s*\(/.test(v)) && scope.refs(v);
}

function sinksIn(stmt: string, scope: GoScope): { kind: GoKind; sink: string; direct: boolean }[] {
  const hits: { kind: GoKind; sink: string; direct: boolean }[] = [];
  const v = view(stmt);
  const each = (re: RegExp, cb: (name: string, args: string[]) => void) => {
    for (const m of stmt.matchAll(re)) {
      const name = m[0].replace(/\s*\($/, "");
      if (!v.includes(name)) continue; // inside a string
      cb(name, callArgs(stmt, (m.index ?? 0) + m[0].length - 1).args);
    }
  };
  each(/\bexec\.(Command|CommandContext)\s*\(/g, (name, args0) => {
    const args = name.endsWith("Context") ? args0.slice(1) : args0;
    if (args.length === 0) return;
    if (SHELLS.test(args[0].trim()) && args.length >= 3 && args.slice(2).some((a) => scope.tainted(a, "command-injection"))) {
      hits.push({ kind: "command-injection", sink: `${name}(${args[0].trim()}, ${args[1].trim()}, ...)`, direct: args.slice(2).some((a) => interpolated(a, scope)) });
    } else if (scope.tainted(args[0], "command-injection")) hits.push({ kind: "command-injection", sink: `${name}(<program from tool input>)`, direct: false });
  });
  // os.Stat/Lstat only reveal metadata, not contents (the JS analysis
  // doesn't count stat either).
  each(/\b(os\.(?:ReadFile|Open|ReadDir)|ioutil\.(?:ReadFile|ReadDir))\s*\(/g, (name, args) => {
    if (args[0] && scope.tainted(args[0], "path-traversal")) hits.push({ kind: "path-traversal", sink: `read:${name}(...)`, direct: interpolated(args[0], scope) });
  });
  each(/\b(os\.(?:WriteFile|Create|OpenFile|Remove|RemoveAll|Rename|Truncate|Chmod)|ioutil\.WriteFile)\s*\(/g, (name, args) => {
    if (args.some((a) => scope.tainted(a, "path-traversal")) && args[0] && (scope.tainted(args[0], "path-traversal") || /Rename/.test(name))) hits.push({ kind: "path-traversal", sink: `write:${name}(...)`, direct: interpolated(args[0], scope) });
  });
  each(/\b(os\.(?:MkdirAll|Mkdir))\s*\(/g, (name, args) => {
    if (args[0] && scope.tainted(args[0], "path-traversal")) hits.push({ kind: "path-traversal", sink: `mkdir:${name}(...)`, direct: false });
  });
  const hostFromInput = (u: string) => {
    if (!scope.tainted(u, "ssrf")) return false;
    const p = literalPrefix(u);
    if (p === undefined) return true;
    return !(/^[a-z][\w+.-]*:\/\/[^/%]+\//i.test(p) || p.startsWith("/"));
  };
  each(/\b(http\.(?:Get|Head|Post|PostForm)|\w*[cC]lient\.(?:Get|Head|Post|PostForm))\s*\(/g, (name, args) => {
    if (args[0] && hostFromInput(args[0])) hits.push({ kind: "ssrf", sink: `${name}(...)`, direct: interpolated(args[0], scope) || /^\w+$/.test(args[0].trim()) });
  });
  each(/\bhttp\.(NewRequest|NewRequestWithContext)\s*\(/g, (name, args) => {
    const u = name.endsWith("Context") ? args[2] : args[1];
    if (u && hostFromInput(u)) hits.push({ kind: "ssrf", sink: `http.${name}(...)`, direct: interpolated(u, scope) || /^\w+$/.test(u.trim()) });
  });
  return hits;
}

function checksIn(stmts: { text: string }[]): { path: boolean; host: boolean } {
  const v = stmts.map((s) => view(s.text)).join("\n");
  return {
    path: /\b(filepath\.(Abs|Clean|EvalSymlinks)|filepath\.Rel)\s*\(/.test(v) && /\b(strings\.HasPrefix|filepath\.Rel|filepath\.IsLocal)\s*\(/.test(v),
    host: /\burl\.Parse\s*\(/.test(v) && /\.(Hostname\(\)|Host)\b/.test(v) && /\ballowed\w*\[|\bAllowed\w*\[|slices\.Contains\s*\(/.test(v),
  };
}

export interface GoFlowHit {
  kind: GoKind;
  hit: SinkHit;
}

/** Follows each tool handler's input to sinks (and one hop into helpers). */
export function findGoSinks(code: string): { hits: GoFlowHit[]; handlers: number } {
  const funcs = parseGoFuncs(code);
  const byName = new Map(funcs.filter((f) => !f.name.startsWith("(")).map((f) => [f.name, f]));
  const meta = goToolMeta(code);
  const toolOf = (f: GoFunc) => meta.find((t) => t.handler === f.name)?.name ?? f.name;
  const out: GoFlowHit[] = [];
  const seen = new Set<string>();
  let handlers = 0;

  const scan = (tool: string, f: GoFunc, scope: GoScope, depth: number, via?: string) => {
    scope.propagate(f.stmts);
    const checks = checksIn(f.stmts);
    for (const st of f.stmts) {
      for (const h of sinksIn(st.text, scope)) {
        const key = `${h.kind}|${st.n}|${h.sink}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const validated = (h.kind === "path-traversal" && checks.path) || (h.kind === "ssrf" && checks.host);
        out.push({ kind: h.kind, hit: { tool, sink: h.sink, line: st.n, text: st.text.slice(0, 160), path: h.direct && !via ? "direct" : "indirect", validated, via } });
      }
      if (depth >= 1) continue;
      for (const m of st.text.matchAll(/(?<![\w.])(\w+)\s*\(/g)) {
        const target = byName.get(m[1]);
        if (!target || target === f || isToolHandler(target)) continue;
        const { args } = callArgs(st.text, (m.index ?? 0) + m[0].length - 1);
        const taint = new Set<string>();
        args.forEach((a, i) => {
          if (scope.tainted(a) && target.params[i]) taint.add(target.params[i].name);
        });
        if (taint.size > 0) scan(tool, target, new GoScope(taint), depth + 1, m[1]);
      }
    }
  };

  for (const f of funcs) {
    if (!isToolHandler(f)) continue;
    handlers++;
    const reqParam = f.params.find((p) => /\bCallToolRequest\b/.test(p.type));
    // go-sdk: the typed arguments come after the request.
    const idx = f.params.indexOf(reqParam!);
    const typedArgs = f.params.slice(idx + 1).map((p) => p.name);
    scan(toolOf(f), f, new GoScope(new Set(typedArgs), reqParam?.name), 0);
  }
  return { hits: out, handlers };
}
