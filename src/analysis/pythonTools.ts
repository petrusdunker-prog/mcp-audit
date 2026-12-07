// Light, line-based reading of Python MCP servers (no Python parser needed):
// finds functions and which of them are MCP tools (@mcp.tool(), @server.tool,
// @app.tool ...), with parameters, docstring / description= text and body
// lines, for the description checks and the Python tool-input flow analysis.

export interface PyDef {
  name: string;
  /** "self.name" for methods, so self.helper(x) can be followed. */
  key: string;
  /** Docstring, or the decorator's description= text. */
  description?: string;
  /** 1-based line of the def. */
  line: number;
  params: string[];
  /** The params that can carry text (not hinted int/float/bool/Literal[...]). */
  textParams: string[];
  /** Body lines (1-based numbers) with their text, docstring excluded. */
  body: { n: number; text: string }[];
  /** Set when a tool decorator is present: the tool's name. */
  tool?: string;
}

/** An MCP tool function. */
export type PyTool = PyDef & { tool: string };

const TOOL_DECORATOR = /^\s*@\w+(\.\w+)*\.tool\b/;
const DEF = /^(\s*)(async\s+)?def\s+(\w+)\s*\(/;

/** Indentation width, counting a tab as 4. */
const indentOf = (s: string) => s.match(/^[ \t]*/)![0].replace(/\t/g, "    ").length;

function stringArg(text: string, key: string): string | undefined {
  const m = text.match(new RegExp(`\\b${key}\\s*=\\s*(?:[rRuU]?)("""[\\s\\S]*?"""|'''[\\s\\S]*?'''|"(?:[^"\\\\]|\\\\.)*"|'(?:[^'\\\\]|\\\\.)*')`));
  if (!m) return undefined;
  const raw = m[1];
  return raw.startsWith('"""') || raw.startsWith("'''") ? raw.slice(3, -3) : raw.slice(1, -1);
}

/** The text between a def's "(" and its MATCHING ")" (the return annotation
 *  can have brackets of its own: -> Annotated[T, Field(...)]). */
function paramList(sig: string): string {
  const open = sig.indexOf("(");
  let depth = 0;
  for (let i = open; i < sig.length; i++) {
    if ("([{".includes(sig[i])) depth++;
    else if (")]}".includes(sig[i]) && --depth === 0) return sig.slice(open + 1, i);
  }
  return sig.slice(open + 1);
}

/** Type-hinted as a number, a bool or a fixed set of values: FastMCP
 *  validates these, so they can't carry text into a sink. */
const SAFE_TYPE = /^(?:Annotated\s*\[\s*)?(?:int|float|bool|complex|decimal\.Decimal|Decimal|datetime(?:\.\w+)?|date|uuid\.UUID|UUID|Literal\s*\[[^\]]*\])(?![\w.])/;

/** Parameters that can carry text (excludes numeric/bool/Literal hints). */
function textParams(sig: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = "";
  for (const ch of paramList(sig)) {
    if ("([{".includes(ch)) depth++;
    if (")]}".includes(ch)) depth--;
    if (ch === "," && depth === 0) {
      out.push(cur);
      cur = "";
    } else cur += ch;
  }
  out.push(cur);
  const safe = new Set<string>();
  for (const p of out) {
    const m = p.trim().match(/^(\w+)\s*:\s*(.+?)\s*(?:=.*)?$/);
    if (m && SAFE_TYPE.test(m[2].trim())) safe.add(m[1]);
  }
  return paramNames(sig).filter((p) => !safe.has(p));
}

/** Parameter names from a def's text, without type hints, defaults, self/ctx. */
function paramNames(sig: string): string[] {
  const inner = paramList(sig);
  const out: string[] = [];
  let depth = 0;
  let cur = "";
  for (const ch of inner) {
    if ("([{".includes(ch)) depth++;
    if (")]}".includes(ch)) depth--;
    if (ch === "," && depth === 0) {
      out.push(cur);
      cur = "";
    } else cur += ch;
  }
  out.push(cur);
  return out
    .map((p) => p.trim().replace(/^\*{1,2}/, "").split(/[:=]/)[0].trim())
    // Only real identifiers: a signature the line reader mis-splits (nested
    // brackets, "-> T" annotations) must not produce names like ") -> F".
    .filter((p) => /^[A-Za-z_]\w*$/.test(p) && p !== "self" && p !== "cls" && p !== "ctx" && p !== "context");
}

const parenDelta = (s: string) => (s.match(/\(/g) ?? []).length - (s.match(/\)/g) ?? []).length;

/** Every function in a file (top level, nested and methods). */
export function parsePythonDefs(code: string): PyDef[] {
  const lines = code.split(/\r?\n/);
  const defs: PyDef[] = [];
  for (let k = 0; k < lines.length; k++) {
    const def = lines[k].match(DEF);
    if (!def) continue;
    // Decorators directly above (each may span lines).
    let decoText = "";
    let d = k - 1;
    while (d >= 0) {
      if (/^\s*@/.test(lines[d])) {
        decoText = lines[d] + "\n" + decoText;
        d--;
        continue;
      }
      // a line inside a multi-line decorator: keep going up to its '@'
      let up = d;
      let acc = "";
      while (up >= 0 && !/^\s*@/.test(lines[up]) && lines[up].trim() !== "" && !DEF.test(lines[up])) acc = lines[up--] + "\n" + acc;
      if (up >= 0 && /^\s*@/.test(lines[up]) && parenDelta(lines[up] + acc) === 0 && parenDelta(lines[up]) > 0) {
        decoText = lines[up] + "\n" + acc + decoText;
        d = up - 1;
        continue;
      }
      break;
    }
    let sig = lines[k];
    let s = k;
    while (!/\)\s*(->[^:]*)?:\s*(#.*)?$/.test(sig) && s + 1 < lines.length) {
      s++;
      sig += " " + lines[s].trim();
    }
    const defIndent = indentOf(lines[k]);
    const body: { n: number; text: string }[] = [];
    for (let b = s + 1; b < lines.length; b++) {
      const t = lines[b];
      if (t.trim() !== "" && indentOf(t) <= defIndent) break;
      body.push({ n: b + 1, text: t });
    }
    let description = TOOL_DECORATOR.test(decoText) ? stringArg(decoText, "description") : undefined;
    const first = body.findIndex((l) => l.text.trim() !== "");
    if (first >= 0) {
      const t = body[first].text.trim();
      const q = t.match(/^[rRuU]?("""|''')/)?.[1];
      if (q) {
        let doc = t.replace(/^[rRuU]?("""|''')/, "");
        let end = first;
        if (!doc.includes(q)) {
          while (end + 1 < body.length && !body[end + 1].text.includes(q)) doc += "\n" + body[++end].text.trim();
          if (end + 1 < body.length) doc += "\n" + body[++end].text.trim();
        }
        doc = doc.slice(0, doc.indexOf(q) >= 0 ? doc.indexOf(q) : undefined).trim();
        description ??= doc;
        body.splice(first, end - first + 1);
      }
    }
    const isMethod = /^\s*\(?\s*self\b/.test(sig.slice(sig.indexOf("(") + 1));
    const tool = TOOL_DECORATOR.test(decoText) ? stringArg(decoText.split("\n").filter((l) => TOOL_DECORATOR.test(l) || !/^\s*@/.test(l)).join("\n"), "name") ?? def[3] : undefined;
    defs.push({ name: def[3], key: isMethod ? `self.${def[3]}` : def[3], description, line: k + 1, params: paramNames(sig), textParams: textParams(sig), body, tool });
  }
  return defs;
}

/** A server that answers the MCP protocol itself instead of using an SDK: it
 *  compares the method to "tools/list" and "tools/call" (or maps them to
 *  handlers). A client only SENDS those names, so it doesn't count. */
export function isHandwrittenPythonServer(code: string): boolean {
  if (!/["']jsonrpc["']/.test(code)) return false;
  const src = code.replace(/^[ \t]*#.*$/gm, "");
  const both = (re: (m: string) => string) => ["tools/list", "tools/call"].every((m) => new RegExp(re(m)).test(src));
  if (both((m) => `(?:==\\s*|\\bcase\\s+|\\bin\\s*[\\[({][^\\])}\\n]{0,300})["']${m}["']|["']${m}["']\\s*==`)) return true;
  // A table of handlers also needs a request's method to be looked up.
  return both((m) => `["']${m}["']\\s*:\\s*(?:self\\.)?[A-Za-z_]`) && /["']method["']\s*[\]),]|[[(]\s*\w*method\w*\s*[\]),]/.test(src);
}

/** The MCP tool functions in a file. */
export function extractPythonTools(code: string): PyTool[] {
  return parsePythonDefs(code).filter((d): d is PyTool => d.tool !== undefined);
}
