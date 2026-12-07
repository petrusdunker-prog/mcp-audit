import { parse } from "@babel/parser";

// Minimal structural view of Babel's AST: we only need type, loc and child
// properties, so a loose type keeps the walker simple.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Node = { type: string; loc?: { start: { line: number } }; start?: number | null; end?: number | null; [k: string]: any };

export function parseSource(code: string, file: string): Node | undefined {
  try {
    return parse(code, {
      sourceType: "unambiguous",
      errorRecovery: true,
      allowReturnOutsideFunction: true,
      plugins: [file.endsWith(".tsx") || file.endsWith(".jsx") ? "jsx" : "typescript", ...(file.endsWith(".tsx") ? (["typescript"] as const) : [])],
    }) as unknown as Node;
  } catch {
    return undefined;
  }
}

/** Depth-first walk over every AST node. Return false from `cb` to skip a
 *  node's children. */
export function walk(node: unknown, cb: (n: Node, parent?: Node) => boolean | void, parent?: Node): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const c of node) walk(c, cb, parent);
    return;
  }
  const n = node as Node;
  if (typeof n.type !== "string") return;
  if (cb(n, parent) === false) return;
  for (const key of Object.keys(n)) {
    if (key === "loc" || key === "start" || key === "end" || key === "extra" || key === "leadingComments" || key === "trailingComments" || key === "innerComments") continue;
    walk(n[key], cb, n);
  }
}

const FUNCTION_TYPES = new Set(["ArrowFunctionExpression", "FunctionExpression", "FunctionDeclaration", "ObjectMethod", "ClassMethod", "ClassPrivateMethod"]);
export const isFunction = (n: Node | undefined): boolean => !!n && FUNCTION_TYPES.has(n.type);

/** The name a call is made to: exec, cp.exec, child_process.execSync -> "exec"/"execSync". */
export function calleeName(call: Node): string | undefined {
  const c = call.callee;
  if (!c) return undefined;
  if (c.type === "Identifier") return c.name;
  if ((c.type === "MemberExpression" || c.type === "OptionalMemberExpression") && !c.computed && c.property?.type === "Identifier") return c.property.name;
  return undefined;
}

/** "a.b.c" for a member chain of identifiers, else undefined. */
export function memberPath(n: Node | undefined): string | undefined {
  if (!n) return undefined;
  if (n.type === "Identifier") return n.name;
  if (n.type === "ThisExpression") return "this";
  if ((n.type === "MemberExpression" || n.type === "OptionalMemberExpression") && !n.computed && n.property?.type === "Identifier") {
    const obj = memberPath(n.object);
    return obj ? `${obj}.${n.property.name}` : undefined;
  }
  if (n.type === "TSNonNullExpression" || n.type === "TSAsExpression" || n.type === "TSSatisfiesExpression") return memberPath(n.expression);
  return undefined;
}

export interface ToolHandler {
  /** Tool name, or "(CallTool handler)" for a single dispatcher function. */
  tool: string;
  fn: Node;
  /** Identifier names that hold tool input when the handler starts. */
  tainted: Set<string>;
  /** Member-path prefixes that are tool input (e.g. "request.params.arguments"). */
  taintedPaths: string[];
}

function bindingNames(pattern: Node | undefined, out: Set<string>): void {
  if (!pattern) return;
  switch (pattern.type) {
    case "Identifier":
      out.add(pattern.name);
      break;
    case "ObjectPattern":
      for (const p of pattern.properties ?? []) {
        if (p.type === "RestElement") bindingNames(p.argument, out);
        else bindingNames(p.value, out);
      }
      break;
    case "ArrayPattern":
      for (const e of pattern.elements ?? []) bindingNames(e, out);
      break;
    case "AssignmentPattern":
      bindingNames(pattern.left, out);
      break;
    case "RestElement":
      bindingNames(pattern.argument, out);
      break;
    case "TSParameterProperty":
      bindingNames(pattern.parameter, out);
      break;
  }
}

/** Top-level function definitions in a file, by name, for one-hop calls. */
export function functionsByName(ast: Node): Map<string, Node> {
  const map = new Map<string, Node>();
  walk(ast, (n) => {
    if (n.type === "FunctionDeclaration" && n.id?.name) map.set(n.id.name, n);
    if (n.type === "VariableDeclarator" && n.id?.type === "Identifier" && isFunction(n.init)) map.set(n.id.name, n.init);
    // Class methods, so this.helper(input) can be followed.
    if ((n.type === "ClassMethod" || n.type === "ClassPrivateMethod") && n.kind === "method") {
      const k = n.key?.type === "PrivateName" ? `#${n.key.id?.name}` : n.key?.name;
      if (k) map.set(`this.${k}`, n);
    }
    if ((n.type === "ClassProperty" || n.type === "ClassPrivateProperty") && isFunction(n.value)) {
      const k = n.key?.type === "PrivateName" ? `#${n.key.id?.name}` : n.key?.name;
      if (k) map.set(`this.${k}`, n.value);
    }
    return undefined;
  });
  return map;
}

function stringValue(n: Node | undefined): string | undefined {
  if (!n) return undefined;
  if (n.type === "StringLiteral") return n.value;
  if (n.type === "TemplateLiteral" && n.expressions.length === 0) return n.quasis.map((q: Node) => q.value.cooked).join("");
  return undefined;
}

/** Top-level `const NAME = "string"` values, for tool names held in constants. */
function constStrings(ast: Node): Map<string, string> {
  const map = new Map<string, string>();
  walk(ast, (n) => {
    if (n.type === "VariableDeclarator" && n.id?.type === "Identifier") {
      const v = stringValue(n.init?.type === "TSAsExpression" ? n.init.expression : n.init);
      if (v !== undefined) map.set(n.id.name, v);
    }
    return undefined;
  });
  return map;
}

/** The handler function inside an argument: the function itself, a named
 *  function in the file, or a function passed into wrapper calls such as
 *  withLogging(async (args) => ...). */
function resolveHandler(a: Node | undefined, fns: Map<string, Node>, depth = 0): Node | undefined {
  if (!a || depth > 4) return undefined;
  if (isFunction(a)) return a;
  if (a.type === "Identifier") return fns.get(a.name);
  if (a.type === "TSAsExpression" || a.type === "TSSatisfiesExpression" || a.type === "ParenthesizedExpression") return resolveHandler(a.expression, fns, depth + 1);
  if (a.type === "CallExpression") {
    for (const arg of [...(a.arguments ?? [])].reverse()) {
      const f = resolveHandler(arg, fns, depth + 1);
      if (f) return f;
    }
  }
  return undefined;
}

/**
 * Finds MCP tool handlers in a parsed file:
 *  - server.registerTool(name, config, handler)
 *  - server.tool(name, [description], [schema], [annotations], handler)
 *  - server.setRequestHandler(CallToolRequestSchema, handler) (one
 *    dispatcher for all tools; input is request.params.arguments), or
 *    setRequestHandler("tools/call", handler) in SDK v2
 * The name may be a string or a constant; handlers may be wrapped in calls.
 */
export function findToolHandlers(ast: Node, opts: { includeNoInput?: boolean } = {}): ToolHandler[] {
  const fns = functionsByName(ast);
  const consts = constStrings(ast);
  const handlers: ToolHandler[] = [];
  walk(ast, (n) => {
    if (n.type !== "CallExpression") return;
    const name = calleeName(n);
    const args: Node[] = n.arguments ?? [];

    if ((name === "registerTool" || name === "tool") && args.length >= 2 && n.callee?.type !== "Identifier") {
      const a0 = args[0];
      const toolName =
        stringValue(a0) ?? (a0?.type === "Identifier" ? consts.get(a0.name) ?? a0.name : memberPath(a0) ?? "(dynamic name)");
      const fn = args.slice(1).reverse().map((a) => resolveHandler(a, fns)).find(Boolean);
      if (!fn) return;
      const tainted = new Set<string>();
      bindingNames(fn.params?.[0], tainted);
      if (tainted.size === 0 && !opts.includeNoInput) return;
      handlers.push({ tool: toolName, fn, tainted, taintedPaths: [] });
    } else if (
      name === "setRequestHandler" &&
      args.length >= 2 &&
      (memberPath(args[0])?.endsWith("CallToolRequestSchema") || stringValue(args[0]) === "tools/call")
    ) {
      const fn = resolveHandler(args[1], fns);
      if (!fn) return;
      const p = fn.params?.[0];
      const tainted = new Set<string>();
      const taintedPaths: string[] = [];
      if (p?.type === "Identifier") taintedPaths.push(`${p.name}.params.arguments`);
      else if (p?.type === "ObjectPattern") {
        // ({ params }) => params.arguments ; ({ params: { arguments: args } })
        for (const prop of p.properties ?? []) {
          if (prop.key?.name !== "params") continue;
          if (prop.value?.type === "Identifier") taintedPaths.push(`${prop.value.name}.arguments`);
          else if (prop.value?.type === "ObjectPattern") {
            for (const inner of prop.value.properties ?? []) if (inner.key?.name === "arguments") bindingNames(inner.value, tainted);
          }
        }
      }
      handlers.push({ tool: "(CallTool handler)", fn, tainted, taintedPaths });
    }
    return undefined;
  });
  return handlers;
}

export interface ToolMeta {
  name: string;
  description?: string;
  annotations?: Record<string, boolean>;
  line?: number;
}

function objectBooleans(obj: Node | undefined): Record<string, boolean> | undefined {
  if (obj?.type !== "ObjectExpression") return undefined;
  const out: Record<string, boolean> = {};
  for (const p of obj.properties ?? []) {
    const k = p.key?.name ?? p.key?.value;
    if (typeof k === "string" && p.value?.type === "BooleanLiteral") out[k] = p.value.value;
  }
  return out;
}

/**
 * Tool name, description and annotations as declared in source:
 *  registerTool(name, { description, annotations: { readOnlyHint, ... } }, cb)
 *  tool(name, "description", schema, { readOnlyHint, ... }, cb)
 */
export function findToolMeta(ast: Node): ToolMeta[] {
  const consts = constStrings(ast);
  const out: ToolMeta[] = [];
  walk(ast, (n) => {
    if (n.type !== "CallExpression") return;
    const name = calleeName(n);
    if ((name !== "registerTool" && name !== "tool") || n.callee?.type === "Identifier") return;
    const args: Node[] = n.arguments ?? [];
    if (args.length < 2) return;
    const a0 = args[0];
    const toolName = stringValue(a0) ?? (a0?.type === "Identifier" ? consts.get(a0.name) : undefined);
    if (!toolName) return;
    let description: string | undefined;
    let annotations: Record<string, boolean> | undefined;
    if (name === "registerTool" && args[1]?.type === "ObjectExpression") {
      for (const p of args[1].properties ?? []) {
        const k = p.key?.name;
        if (k === "description") description = stringValue(p.value);
        if (k === "annotations") annotations = objectBooleans(p.value);
      }
    } else {
      description = stringValue(args[1]);
      for (const a of args.slice(1)) {
        const b = objectBooleans(a);
        if (b && Object.keys(b).some((k) => k.endsWith("Hint"))) annotations = b;
      }
    }
    out.push({ name: toolName, description, annotations, line: n.loc?.start.line });
    return undefined;
  });
  // Low-level servers list tools as plain objects in the ListTools handler:
  // { name: "x", description: "...", inputSchema: {...}, annotations: {...} }
  const seen = new Set(out.map((m) => m.name));
  walk(ast, (n) => {
    if (n.type !== "ObjectExpression") return undefined;
    const props = new Map<string, Node>();
    for (const p of n.properties ?? []) {
      const k = p.type === "ObjectProperty" && !p.computed ? (p.key?.name ?? p.key?.value) : undefined;
      if (typeof k === "string") props.set(k, p.value);
    }
    if (!props.has("inputSchema") && !props.has("input_schema")) return undefined;
    const nameNode = props.get("name");
    const toolName = stringValue(nameNode) ?? (nameNode?.type === "Identifier" ? consts.get(nameNode.name) : undefined);
    if (!toolName || seen.has(toolName)) return undefined;
    seen.add(toolName);
    out.push({ name: toolName, description: stringValue(props.get("description")), annotations: objectBooleans(props.get("annotations")), line: n.loc?.start.line });
    return undefined;
  });
  return out;
}

const DESTRUCTIVE_CALL = new Set(["rm", "rmSync", "rmdir", "rmdirSync", "unlink", "unlinkSync", "truncate", "truncateSync", "rimraf", "remove", "removeSync", "emptyDir", "emptyDirSync"]);
const AMBIGUOUS_CALL = new Set(["remove", "removeSync", "emptyDir", "emptyDirSync", "outputFile", "outputFileSync", "cp"]);
const MUTATING_CALL = new Set(["writeFile", "writeFileSync", "appendFile", "appendFileSync", "mkdir", "mkdirSync", "rename", "renameSync", "copyFile", "copyFileSync", "cp", "cpSync", "createWriteStream", "outputFile", "outputFileSync"]);

export interface CodeEffect {
  effect: "destructive" | "mutating";
  /** The call that shows it, e.g. "rm(...)". */
  call: string;
}

/**
 * What each tool's code does to files, whatever its name says: deletes
 * (rm, unlink, ...) or writes (writeFile, mkdir, ...). Looks in the handler
 * and in same-file helpers it calls (one hop). For a single CallTool
 * dispatcher, calls are attributed to tools by `case "name":` or
 * `if (name === "name")` blocks.
 */
export function toolCodeEffects(ast: Node): Map<string, CodeEffect> {
  const fns = functionsByName(ast);
  const out = new Map<string, CodeEffect>();
  const effectOf = (body: Node | undefined, hop = 0): CodeEffect | undefined => {
    let best: CodeEffect | undefined;
    walk(body, (n) => {
      if (best?.effect === "destructive") return false;
      if (n.type !== "CallExpression") return undefined;
      const name = calleeName(n);
      if (!name) return undefined;
      // fs.rm / fsp.unlink / bare rm(...). remove()/emptyDir() only count on
      // an fs-extra-like owner: as bare calls they could be anything.
      const owner = n.callee?.type === "MemberExpression" ? memberPath(n.callee.object) ?? "?" : "";
      const fsOwner = /(^|\.)(fs|fsp|fse|fsPromises|promises|fsExtra)$/.test(owner);
      const fsLike = fsOwner || (owner === "" && !AMBIGUOUS_CALL.has(name));
      if (fsLike && DESTRUCTIVE_CALL.has(name)) best = { effect: "destructive", call: `${name}(...)` };
      else if (fsLike && MUTATING_CALL.has(name) && !best) best = { effect: "mutating", call: `${name}(...)` };
      else if (hop === 0 && n.callee?.type === "Identifier" && fns.has(name)) {
        const inner = effectOf(fns.get(name)!.body, hop + 1);
        if (inner && (!best || inner.effect === "destructive")) best = inner;
      }
      return undefined;
    });
    return best;
  };
  const set = (tool: string, e: CodeEffect | undefined) => {
    if (!e) return;
    const prev = out.get(tool);
    if (!prev || (prev.effect === "mutating" && e.effect === "destructive")) out.set(tool, e);
  };
  for (const h of findToolHandlers(ast, { includeNoInput: true })) {
    if (h.tool !== "(CallTool handler)") {
      set(h.tool, effectOf(h.fn.body));
      continue;
    }
    walk(h.fn.body, (n) => {
      if (n.type === "SwitchCase" && stringValue(n.test)) set(stringValue(n.test)!, effectOf(n.consequent));
      if (n.type === "IfStatement" && n.test?.type === "BinaryExpression" && (n.test.operator === "===" || n.test.operator === "==")) {
        const lit = stringValue(n.test.right) ?? stringValue(n.test.left);
        if (lit) set(lit, effectOf(n.consequent));
      }
      return undefined;
    });
  }
  return out;
}

const isLiteral = (n: Node | undefined): boolean =>
  !!n &&
  (n.type === "StringLiteral" ||
    n.type === "NumericLiteral" ||
    n.type === "BooleanLiteral" ||
    n.type === "NullLiteral" ||
    (n.type === "TemplateLiteral" && n.expressions.length === 0) ||
    (n.type === "ArrayExpression" && (n.elements ?? []).every(isLiteral)) ||
    (n.type === "ObjectExpression" && (n.properties ?? []).every((p: Node) => p.type === "ObjectProperty" && !p.computed && isLiteral(p.value))));

/** Property names that hold a literal in every object of a list. */
function literalPropsOfAll(elements: Node[]): Set<string> {
  let common: Set<string> | undefined;
  for (const e of elements) {
    if (e?.type !== "ObjectExpression") return new Set();
    const here = new Set<string>();
    for (const p of e.properties ?? []) {
      const k = p.type === "ObjectProperty" && !p.computed ? (p.key?.name ?? p.key?.value) : undefined;
      if (typeof k === "string" && isLiteral(p.value)) here.add(k);
    }
    common = common ? new Set([...common].filter((k) => here.has(k))) : here;
  }
  return common ?? new Set();
}

/** x.replace(/'/g, "''") (PowerShell/SQL) or x.replace(/'/g, "'\\''") (sh):
 *  single quotes escaped for a single-quoted string, where nothing else is
 *  special. Escaping " with a backslash does NOT count: inside double quotes
 *  a shell still expands $(...) and backticks. */
function isQuoteEscape(pattern: Node | undefined, replacement: Node | undefined): boolean {
  if (pattern?.type !== "RegExpLiteral" || !pattern.flags?.includes("g")) return false;
  if (pattern.pattern !== "'" && pattern.pattern !== "\\'") return false;
  const rep = stringValue(replacement);
  return rep === "''" || rep === "'\\''";
}

/** Names of file-level constants that are pure literal lookup tables. */
export function literalTableNames(ast: Node): Set<string> {
  const out = new Set<string>();
  walk(ast, (n) => {
    // Only `const` tables: a `let` can be replaced.
    if (n.type !== "VariableDeclaration" || n.kind !== "const") return undefined;
    for (const d of n.declarations ?? []) {
      if (d.id?.type !== "Identifier") continue;
      let init = d.init;
      while (init && (init.type === "TSAsExpression" || init.type === "TSSatisfiesExpression")) init = init.expression;
      if ((init?.type === "ObjectExpression" || init?.type === "ArrayExpression") && isLiteral(init)) out.add(d.id.name);
    }
    return undefined;
  });
  // ...and never written to: TABLE[k] = x, TABLE.push(x), Object.assign(TABLE, ...)
  if (out.size > 0) {
    walk(ast, (n) => {
      if (n.type === "AssignmentExpression" && (n.left?.type === "MemberExpression" || n.left?.type === "OptionalMemberExpression") && n.left.object?.type === "Identifier") out.delete(n.left.object.name);
      if (n.type === "CallExpression") {
        const c = n.callee;
        if ((c?.type === "MemberExpression" || c?.type === "OptionalMemberExpression") && c.object?.type === "Identifier" && /^(push|unshift|splice|fill|copyWithin|set|sort|reverse)$/.test(c.property?.name ?? "")) out.delete(c.object.name);
        if (calleeName(n) === "assign" && n.arguments?.[0]?.type === "Identifier") out.delete(n.arguments[0].name);
      }
      return undefined;
    });
  }
  return out;
}

/**
 * Functions in a file whose every return is an encoded URL: u.toString() /
 * u.href / String(u) for u = new URL(...) or new URLSearchParams(...), or
 * new URLSearchParams(...).toString() directly. Maps each to the parameter
 * positions that reach the URL's base (new URL(base)): input there still
 * picks the host, so a call only cleans when those arguments are clean.
 */
export function urlEncoderNames(fns: Map<string, Node>): Map<string, number[]> {
  const out = new Map<string, number[]>();
  const isUrlCtor = (n: Node | undefined) => n?.type === "NewExpression" && (n.callee?.name === "URL" || n.callee?.name === "URLSearchParams");
  for (const [name, fn] of fns) {
    const urlVars = new Set<string>();
    const baseExprs: Node[] = [];
    const returns: Node[] = [];
    let mutated = false;
    walk(fn.body, (n) => {
      if (isFunction(n) && n !== fn) return false;
      if (n.type === "VariableDeclarator" && n.id?.type === "Identifier" && isUrlCtor(n.init)) urlVars.add(n.id.name);
      if (n.type === "NewExpression" && n.callee?.name === "URL") baseExprs.push(...(n.arguments ?? []));
      if (n.type === "ReturnStatement") returns.push(n.argument);
      // u.href = x / u.host = x / u = x: the URL is no longer the fixed one.
      if (n.type === "AssignmentExpression") {
        const left = n.left;
        if (left?.type === "Identifier" || (left?.type === "MemberExpression" && /^(href|host|hostname|protocol|origin|port|pathname|username|password)$/.test(left.property?.name ?? ""))) mutated = true;
      }
      return undefined;
    });
    if (mutated && [...urlVars].length > 0) continue;
    if (fn.body?.type !== "BlockStatement") returns.push(fn.body);
    const encoded = (r: Node | undefined): boolean => {
      if (!r) return false;
      const obj = r.type === "CallExpression" ? (calleeName(r) === "toString" ? r.callee.object : calleeName(r) === "String" ? r.arguments?.[0] : undefined) : r.type === "MemberExpression" && r.property?.name === "href" ? r.object : undefined;
      return !!obj && ((obj.type === "Identifier" && urlVars.has(obj.name)) || isUrlCtor(obj));
    };
    if (returns.length === 0 || !returns.every(encoded)) continue;
    const baseParams: number[] = [];
    (fn.params ?? []).forEach((p: Node, i: number) => {
      const names = new Set<string>();
      bindingNames(p, names);
      const used = baseExprs.some((b) => {
        let hit = false;
        walk(b, (x) => {
          if (x.type === "Identifier" && names.has(x.name)) hit = true;
          return undefined;
        });
        return hit;
      });
      if (used) baseParams.push(i);
    });
    out.set(name, baseParams);
  }
  return out;
}

/** Calls that clean or check a value: their result is treated as safe. */
const SANITIZER = /escape|quote|sanitiz|validat|allowlist|whitelist|basename|parseInt|parseFloat|Number|Boolean|encodeURIComponent/i;

/**
 * Is this function a path-containment guard? Two shapes:
 *  - "strict": path.relative(root, p) checked for a leading ".." (the
 *    recommended fix). Its result is treated as safe.
 *  - "prefix": resolves/realpaths the path and checks .startsWith(root).
 *    A bare prefix check can be fooled (/root vs /root-evil), so it only
 *    counts as a check, which lowers severity.
 */
export function pathGuardKind(fn: Node): "strict" | "prefix" | undefined {
  let relative = false;
  let dotdot = false;
  let resolves = false;
  let prefix = false;
  let sepPrefix = false;
  walk(fn.body, (n) => {
    if (n.type !== "CallExpression") return undefined;
    const name = calleeName(n);
    if (name === "relative") relative = true;
    if (name === "resolve" || name === "realpath" || name === "realpathSync" || name === "normalize") resolves = true;
    if (name === "startsWith") {
      const a = n.arguments?.[0];
      const lit = stringValue(a) ?? (a?.type === "BinaryExpression" ? stringValue(a.left) : undefined);
      if (lit !== undefined && lit.startsWith("..")) dotdot = true;
      else if (isSepSuffixed(a)) sepPrefix = true;
      else if (a && a.type !== "StringLiteral" && a.type !== "TemplateLiteral") prefix = true;
    }
    return undefined;
  });
  if (relative && dotdot) return "strict";
  // resolve + startsWith anywhere in a helper only counts as a check: these
  // calls aren't linked to the value returned or to a rejection. Helpers
  // that really gate and return the value are found by their gates instead
  // (see guardsFor / collectStrictGates).
  if (resolves && (prefix || sepPrefix)) return "prefix";
  return undefined;
}

/** root + sep, root + path.sep, root + "/", `${root}/`, `${root}${sep}`. */
export function isSepSuffixed(a: Node | undefined): boolean {
  if (!a) return false;
  const isSep = (x: Node | undefined) => !!x && (x.type === "Identifier" ? x.name === "sep" : memberPath(x)?.endsWith(".sep") === true || stringValue(x) === "/" || stringValue(x) === "\\");
  if (a.type === "BinaryExpression" && a.operator === "+") return isSep(a.right) || (a.right?.type === "StringLiteral" && /[\\/]$/.test(a.right.value));
  if (a.type === "TemplateLiteral" && a.expressions.length > 0) {
    const tail = a.quasis[a.quasis.length - 1]?.value?.cooked ?? "";
    return /[\\/]$/.test(tail) || (tail === "" && isSep(a.expressions[a.expressions.length - 1]));
  }
  return false;
}

export class TaintScope {
  /** variable -> the tainted variables it was built from, so a check on
   *  either end of a chain (file -> full = resolve(file)) can be matched. */
  parents = new Map<string, Set<string>>();
  /** variable -> the expression it was last assigned from (for looking
   *  through `const url = ...; fetch(url)`). */
  defs = new Map<string, Node>();
  /** Helper functions in scope that keep a path inside a root (strict), or
   *  check it with a plain prefix (checks only). */
  guards = new Set<string>();
  checks = new Set<string>();
  /** File-level constants made only of literals (lookup tables): indexing
   *  one with tool input yields a fixed value, not the input. */
  literalTables = new Set<string>();
  /** Same-file functions that return an encoded URL (new URL(...) with
   *  searchParams, URLSearchParams): their result can't break out of quotes.
   *  Value: argument positions that pick the URL's base (must be clean). */
  encoders = new Map<string, number[]>();
  /** for (const p of list): properties of p that are literals in every
   *  element of list, so p.cmd stays clean even if p.args carries input. */
  cleanProps = new Map<string, Set<string>>();
  /** Same-file helpers whose return value never carries their parameters. */
  cleanReturners = new Set<string>();
  /** Variables proven safe by a gate in this function: an `if` that throws
   *  or returns unless resolve(...) startsWith(root + sep), or unless the
   *  URL's hostname is in an allowlist (.has/.includes). */
  strict = new Set<string>();
  /** Same-file functions that return a strict boolean check of their first
   *  argument (resolve(p).startsWith(ROOT + sep)): `if (!fn(x)) throw` gates x. */
  strictCheckers = new Set<string>();
  /** Which kind of sink is being looked for (some cleanings only apply to one). */
  sinkKind?: string;
  constructor(public names: Set<string>, public paths: string[]) {}

  /** Finds strict gates in a function (call after propagate). */
  collectStrictGates(fn: Node): void {
    const unwrap = (x: Node | undefined): Node | undefined => {
      let y = x;
      while (y && (y.type === "AwaitExpression" || y.type === "TSAsExpression" || y.type === "TSNonNullExpression" || y.type === "ParenthesizedExpression")) y = y.argument ?? y.expression;
      return y;
    };
    // The rejecting branch must always leave: `throw`/`return` itself, or as a
    // top-level statement of its block (not inside a further `if`).
    const exits = (s: Node | undefined): boolean =>
      !!s && (s.type === "ThrowStatement" || s.type === "ReturnStatement" || (s.type === "BlockStatement" && (s.body ?? []).some((x: Node) => x.type === "ThrowStatement" || x.type === "ReturnStatement")));
    const resolvedVar = (x: Node | undefined): string | undefined => {
      if (x?.type !== "Identifier") return undefined;
      const def = unwrap(this.defs.get(x.name));
      const n = def?.type === "CallExpression" ? calleeName(def) : undefined;
      return n && /^(resolve|realpath|realpathSync|normalize)$/.test(n) ? x.name : undefined;
    };
    walk(fn.body, (n) => {
      if (n.type !== "IfStatement" || !exits(n.consequent)) return undefined;
      walk(n.test, (c, parent) => {
        if (c.type !== "CallExpression") return undefined;
        // Only `if (!allowed(x)) throw` gates; `if (blocked(x)) throw` is a
        // deny-list and proves nothing.
        if (!(parent?.type === "UnaryExpression" && parent.operator === "!")) return undefined;
        const name = calleeName(c);
        // !full.startsWith(ROOT + sep)
        if (name === "startsWith" && isSepSuffixed(c.arguments?.[0])) {
          const v = resolvedVar(c.callee?.object);
          if (v) this.strict.add(v);
        }
        // !isInsideRoot(p), where isInsideRoot returns such a check
        if (c.callee?.type === "Identifier" && this.strictCheckers.has(c.callee.name)) {
          const a = unwrap(c.arguments?.[0]);
          if (a?.type === "Identifier") this.strict.add(a.name);
        }
        // !ALLOWED.has(u.hostname) / !HOSTS.includes(new URL(url).hostname)
        if ((name === "has" || name === "includes") && c.arguments?.[0]) {
          const a = unwrap(c.arguments[0]);
          if ((a?.type === "MemberExpression" || a?.type === "OptionalMemberExpression") && !a.computed && (a.property?.name === "hostname" || a.property?.name === "host")) {
            const obj = unwrap(a.object);
            if (obj?.type === "Identifier") {
              this.strict.add(obj.name);
              const def = unwrap(this.defs.get(obj.name)) ?? undefined;
              const src = def?.type === "NewExpression" && def.callee?.name === "URL" ? unwrap(def.arguments?.[0]) : undefined;
              if (src?.type === "Identifier") this.strict.add(src.name);
            } else if (obj?.type === "NewExpression" && obj.callee?.name === "URL" && unwrap(obj.arguments?.[0])?.type === "Identifier") {
              this.strict.add(unwrap(obj.arguments[0])!.name);
            }
          }
        }
        return undefined;
      });
      return undefined;
    });
    // A checked value that's changed afterwards (u.hostname = ..., full = ...)
    // proves nothing.
    if (this.strict.size > 0) {
      walk(fn.body, (n) => {
        if (n.type !== "AssignmentExpression" && n.type !== "UpdateExpression") return undefined;
        const target = n.type === "AssignmentExpression" ? n.left : n.argument;
        const root = target?.type === "Identifier" ? target.name : memberPath(target)?.split(".")[0];
        if (root) this.strict.delete(root);
        return undefined;
      });
    }
  }

  /** Every piece of tool input in these sink arguments passed a strict gate. */
  strictlyCovered(args: Node[]): boolean {
    if (this.strict.size === 0) return false;
    const used = new Set<string>();
    for (const a of args) for (const id of this.taintedIdents(a)) used.add(id);
    let viaPath = false;
    for (const a of args) if (this.isTainted(a) && this.taintedIdents(a).size === 0) viaPath = true;
    return used.size > 0 && !viaPath && [...used].every((u) => this.strict.has(u));
  }

  /** A call whose result is clean: a sanitiser or strict guard, an encoded
   *  URL builder, a quote-escaping replace, or list.map(x => guard(x)). */
  private cleans(call: Node): boolean {
    const name = calleeName(call);
    if (!name) return false;
    if (SANITIZER.test(name) || this.guards.has(name)) return true;
    if (call.callee?.type === "Identifier" && this.cleanReturners.has(name)) return true;
    const baseParams = this.encoders.get(name);
    if (baseParams && call.callee?.type === "Identifier" && baseParams.every((i) => !this.isTainted(call.arguments?.[i]))) return true;
    // Escaping quotes only helps inside a quoted shell/PowerShell string: a
    // path or URL with escaped quotes still goes wherever the input says.
    if (this.sinkKind === "command-injection" && (name === "replace" || name === "replaceAll") && isQuoteEscape(call.arguments?.[0], call.arguments?.[1])) return true;
    if (name === "map" && isFunction(call.arguments?.[0])) {
      let body = call.arguments[0].body;
      if (body?.type === "BlockStatement" && body.body?.length === 1 && body.body[0].type === "ReturnStatement") body = body.body[0].argument;
      while (body?.type === "AwaitExpression") body = body.argument;
      return body?.type === "CallExpression" && this.cleans(body);
    }
    return false;
  }

  /** Tainted identifier names used inside an expression. */
  taintedIdents(expr: Node | undefined): Set<string> {
    const out = new Set<string>();
    walk(expr, (n, parent) => {
      if (isFunction(n)) return false;
      if (n.type === "Identifier" && this.names.has(n.name)) {
        const isKey = parent && (parent.type === "MemberExpression" || parent.type === "OptionalMemberExpression") && parent.property === n && !parent.computed;
        if (!isKey) out.add(n.name);
      }
      return undefined;
    });
    return out;
  }

  /** Does this expression carry tool input? */
  isTainted(expr: Node | undefined): boolean {
    if (!expr) return false;
    let found = false;
    walk(expr, (n, parent) => {
      if (found) return false;
      if (isFunction(n)) return false; // a callback's body isn't the value
      if (n.type === "CallExpression" && this.cleans(n)) return false;
      // `cond ? a : b`: the condition picks a branch, it isn't the value.
      if (n.type === "ConditionalExpression") {
        if (this.isTainted(n.consequent) || this.isTainted(n.alternate)) found = true;
        return false;
      }
      if (n.type === "Identifier" && this.names.has(n.name)) {
        // Skip property keys: obj.path / { path: 1 } are not the variable.
        const isKey =
          parent &&
          (((parent.type === "MemberExpression" || parent.type === "OptionalMemberExpression") && parent.property === n && !parent.computed) ||
            ((parent.type === "ObjectProperty" || parent.type === "Property") && parent.key === n && !parent.computed && !parent.shorthand));
        if (!isKey) {
          found = true;
          return false;
        }
      }
      if (n.type === "MemberExpression" || n.type === "OptionalMemberExpression") {
        // TABLE[input]: the value comes from the table, not the input.
        if (n.computed && n.object?.type === "Identifier" && this.literalTables.has(n.object.name)) return false;
        // p.cmd where cmd is a literal in every element p was taken from.
        if (!n.computed && n.object?.type === "Identifier" && this.cleanProps.get(n.object.name)?.has(n.property?.name)) return false;
        const mp = memberPath(n);
        if (mp && this.paths.some((p) => mp === p || mp.startsWith(p + "."))) {
          found = true;
          return false;
        }
      }
      return undefined;
    });
    return found;
  }

  /** Forward pass over a function body: any variable assigned from tool
   *  input becomes tool input too. Repeats until nothing changes. */
  propagate(fn: Node): void {
    for (let pass = 0; pass < 4; pass++) {
      const before = this.names.size;
      walk(fn.body, (n) => {
        if (isFunction(n) && n !== fn) {
          // Inline callbacks (arr.map(x => ...)) share scope for our purposes.
        }
        const record = (target: Node, from: Node) => {
          const added = new Set<string>();
          bindingNames(target, added);
          const src = this.taintedIdents(from);
          for (const a of added) {
            this.names.add(a);
            if (target.type === "Identifier") this.defs.set(a, from);
            const set = this.parents.get(a) ?? new Set<string>();
            for (const p of src) if (p !== a) set.add(p);
            this.parents.set(a, set);
          }
        };
        if (n.type === "VariableDeclarator" && n.init && this.isTainted(n.init)) record(n.id, n.init);
        // Destructuring tool input out of its parent object:
        //   const { name, arguments: args } = request.params;
        // only the properties that are (or contain) tool input become tainted,
        // so `name` here stays clean.
        else if (n.type === "VariableDeclarator" && n.id?.type === "ObjectPattern" && n.init) {
          let init = n.init;
          while (init && (init.type === "TSAsExpression" || init.type === "TSNonNullExpression" || init.type === "ParenthesizedExpression" || init.type === "AwaitExpression")) init = init.expression ?? init.argument;
          const base = memberPath(init);
          if (base) {
            for (const prop of n.id.properties ?? []) {
              const key = prop.type === "ObjectProperty" && !prop.computed ? (prop.key?.name ?? prop.key?.value) : undefined;
              if (typeof key !== "string") continue;
              const full = `${base}.${key}`;
              if (this.paths.some((p) => full === p || full.startsWith(p + "."))) record(prop.value, init);
              // Deeper paths stay paths: const { params } = request -> params.arguments
              else for (const p of this.paths) if (p.startsWith(full + ".") && prop.value?.type === "Identifier") {
                const rest = p.slice(full.length);
                if (!this.paths.includes(prop.value.name + rest)) this.paths.push(prop.value.name + rest);
              }
            }
          }
        }
        if (n.type === "AssignmentExpression" && this.isTainted(n.right)) {
          record(n.left, n.right);
          // obj.prop = input / obj[k] = input: the object now carries input.
          let root = n.left;
          while (root && (root.type === "MemberExpression" || root.type === "OptionalMemberExpression")) root = root.object;
          if (root?.type === "Identifier" && root !== n.left) this.names.add(root.name);
        }
        // for (const x of taintedList)
        if ((n.type === "ForOfStatement" || n.type === "ForInStatement") && this.isTainted(n.right)) {
          const left = n.left?.type === "VariableDeclaration" ? n.left.declarations?.[0]?.id : n.left;
          bindingNames(left, this.names);
          // for (const p of [{ cmd: "mpv", args: [input] }, ...]): p.cmd is fixed.
          const list = n.right?.type === "Identifier" ? this.defs.get(n.right.name) : n.right;
          if (n.type === "ForOfStatement" && left?.type === "Identifier" && list?.type === "ArrayExpression") {
            const props = literalPropsOfAll(list.elements ?? []);
            // p.cmd = input inside the loop: that property isn't fixed any more.
            walk(n.body, (m) => {
              if (m.type === "AssignmentExpression" && m.left?.type === "MemberExpression" && m.left.object?.type === "Identifier" && m.left.object.name === left.name) {
                if (m.left.computed) props.clear();
                else props.delete(m.left.property?.name);
              }
              return undefined;
            });
            if (props.size > 0) this.cleanProps.set(left.name, props);
          }
        }
        return undefined;
      });
      if (this.names.size === before) break;
    }
  }

  /** Variables that are checked somewhere in this function: a regex .test,
   *  an allowlist .includes/.has, .startsWith, a schema .parse, or a
   *  sanitiser call, applied to the variable itself (parseInt(exec(cmd))
   *  checks the command's OUTPUT, not its input, and doesn't count). */
  validatedNames(fn: Node): Set<string> {
    const out = new Set<string>();
    const directIdent = (a: Node | undefined): string | undefined => {
      let x = a;
      while (x && (x.type === "TSAsExpression" || x.type === "TSNonNullExpression" || x.type === "ParenthesizedExpression")) x = x.expression;
      if (!x) return undefined;
      if (x.type === "Identifier" && this.names.has(x.name)) return x.name;
      if (x.type === "MemberExpression" || x.type === "OptionalMemberExpression") {
        const root = memberPath(x)?.split(".")[0];
        if (root && this.names.has(root)) return memberPath(x);
      }
      return undefined;
    };
    walk(fn.body, (n) => {
      if (n.type !== "CallExpression") return;
      const name = calleeName(n);
      if (!name) return;
      const args: Node[] = n.arguments ?? [];
      const cands: (string | undefined)[] = [];
      if (["test", "includes", "has", "startsWith", "match", "parse", "safeParse"].includes(name)) cands.push(...args.map(directIdent), directIdent(n.callee?.object));
      if (SANITIZER.test(name) || this.guards.has(name) || this.checks.has(name)) cands.push(...args.map(directIdent));
      for (const c of cands) if (c) out.add(c);
      return undefined;
    });
    return out;
  }

  /** Is any tool input reaching these sink arguments covered by a check, on
   *  the variable itself or on something it was built from / built into? */
  argsValidated(args: Node[], validated: Set<string>): boolean {
    if (validated.size === 0) return false;
    const covered = (name: string, seen = new Set<string>()): boolean => {
      if (seen.has(name)) return false;
      seen.add(name);
      if (validated.has(name) || [...validated].some((v) => v.startsWith(name + "."))) return true;
      for (const p of this.parents.get(name) ?? []) if (covered(p, seen)) return true;
      return false;
    };
    // Also a check on something built FROM the variable:
    // const u = new URL(url); if (!ALLOWED.includes(u.hostname)) throw; fetch(url)
    const ancestors = (name: string, seen = new Set<string>()): Set<string> => {
      for (const p of this.parents.get(name) ?? []) if (!seen.has(p)) { seen.add(p); ancestors(p, seen); }
      return seen;
    };
    const coveredByChild = (name: string): boolean =>
      [...validated].some((v) => {
        const root = v.split(".")[0];
        return root !== name && ancestors(root).has(name);
      });
    const used = new Set<string>();
    for (const a of args) for (const id of this.taintedIdents(a)) used.add(id);
    // Member paths like args.host checked directly.
    for (const a of args) walk(a, (n) => {
      if (n.type === "MemberExpression" || n.type === "OptionalMemberExpression") {
        const mp = memberPath(n);
        if (mp && validated.has(mp)) used.add("__member__");
      }
      return undefined;
    });
    if (used.has("__member__")) return true;
    return used.size > 0 && [...used].some((u) => covered(u) || coveredByChild(u));
  }
}

export interface SinkHit {
  tool: string;
  sink: string;
  /** File the sink is in (relative), when it's not the tool's own file. */
  file?: string;
  line: number;
  /** Source text of the sink call (for a stable id), truncated. */
  text: string;
  /** "direct": tool input written straight into the sink; "indirect": via a
   *  variable or helper function. */
  path: "direct" | "indirect";
  validated: boolean;
  /** For helper-function hits, the helper's name. */
  via?: string;
}

export type SinkMatcher = (call: Node, scope: TaintScope, code: string) => { sink: string; direct: boolean } | undefined;

/** One parsed source file, with what it defines and imports. */
export interface FileCtx {
  rel: string;
  code: string;
  ast: Node;
  fns: Map<string, Node>;
  /** local name -> { spec, imported name } for relative imports. */
  imports: Map<string, { spec: string; name: string }>;
}

export function buildFileCtx(rel: string, code: string, ast: Node): FileCtx {
  const imports = new Map<string, { spec: string; name: string }>();
  walk(ast, (n) => {
    if (n.type === "ImportDeclaration" && typeof n.source?.value === "string" && n.source.value.startsWith(".")) {
      for (const sp of n.specifiers ?? []) {
        if (sp.type === "ImportSpecifier") imports.set(sp.local.name, { spec: n.source.value, name: sp.imported?.name ?? sp.imported?.value ?? sp.local.name });
        else if (sp.type === "ImportDefaultSpecifier") imports.set(sp.local.name, { spec: n.source.value, name: "default" });
      }
      return false;
    }
    // const { a, b: c } = require("./x")
    if (n.type === "VariableDeclarator" && n.init?.type === "CallExpression" && n.init.callee?.name === "require" && n.init.arguments?.[0]?.value?.startsWith?.(".")) {
      const spec = n.init.arguments[0].value;
      if (n.id?.type === "ObjectPattern") for (const pr of n.id.properties ?? []) if (pr.value?.type === "Identifier") imports.set(pr.value.name, { spec, name: pr.key?.name ?? pr.value.name });
    }
    return undefined;
  });
  const fns = functionsByName(ast);
  // export default function x() {} / export default async (args) => {}
  walk(ast, (n) => {
    if (n.type === "ExportDefaultDeclaration" && isFunction(n.declaration)) fns.set("default", n.declaration);
    return undefined;
  });
  return { rel, code, ast, fns, imports };
}

/** Loads (and caches) the file a relative import points to. */
export type ImportLoader = (fromRel: string, spec: string) => FileCtx | undefined;

const MAX_HOPS = 2;

/** Object literals bound to a name in a file whose values include functions
 *  (dispatch tables like `const handlers = { async run(args) {...} }`). */
const tableCache = new WeakMap<FileCtx, Map<string, Map<string, Node>>>();
function objectTables(file: FileCtx): Map<string, Map<string, Node>> {
  let tables = tableCache.get(file);
  if (tables) return tables;
  tables = new Map();
  walk(file.ast, (n) => {
    if (n.type !== "VariableDeclarator" || n.id?.type !== "Identifier") return undefined;
    let init = n.init;
    while (init && (init.type === "TSAsExpression" || init.type === "TSSatisfiesExpression")) init = init.expression;
    if (init?.type !== "ObjectExpression") return undefined;
    const entries = new Map<string, Node>();
    for (const p of init.properties ?? []) {
      const key = p.computed ? undefined : (p.key?.name ?? p.key?.value);
      if (typeof key !== "string") continue;
      if (p.type === "ObjectMethod") entries.set(key, p);
      else if (p.type === "ObjectProperty" && isFunction(p.value)) entries.set(key, p.value);
    }
    if (entries.size > 0) tables!.set(n.id.name, entries);
    return undefined;
  });
  tableCache.set(file, tables);
  return tables;
}

/**
 * Runs `matcher` over every call inside each tool handler, following tool
 * input into helper functions: same-file ones, and ones imported from other
 * files through relative imports (up to two hops).
 */
export function findSinks(ctx: FileCtx, matcher: SinkMatcher, load?: ImportLoader, sinkKind?: string): SinkHit[] {
  const hits: SinkHit[] = [];
  const visited = new Set<Node>();
  const text = (code: string, n: Node) => code.slice(n.start ?? 0, Math.min(n.end ?? 0, (n.start ?? 0) + 160)).replace(/\s+/g, " ");

  const resolveCallee = (file: FileCtx, name: string): { fn: Node; file: FileCtx } | undefined => {
    const local = file.fns.get(name);
    if (local) return { fn: local, file };
    const imp = file.imports.get(name);
    if (imp && load) {
      const target = load(file.rel, imp.spec);
      const fn = target?.fns.get(imp.name);
      if (target && fn) return { fn, file: target };
    }
    return undefined;
  };

  // Path guards each file can call: its own functions and imported ones.
  const guardCache = new Map<FileCtx, { guards: Set<string>; checks: Set<string>; literalTables: Set<string>; encoders: Map<string, number[]>; cleanReturners: Set<string>; strictCheckers: Set<string> }>();
  const guardsFor = (file: FileCtx) => {
    let g = guardCache.get(file);
    if (g) return g;
    g = { guards: new Set<string>(), checks: new Set<string>(), literalTables: literalTableNames(file.ast), encoders: urlEncoderNames(file.fns), cleanReturners: new Set<string>(), strictCheckers: new Set<string>() };
    const names = new Set([...file.fns.keys(), ...file.imports.keys()]);
    for (const name of names) {
      const target = resolveCallee(file, name);
      const kind = target && pathGuardKind(target.fn);
      if (kind === "strict") g.guards.add(name);
      else if (kind === "prefix") g.checks.add(name);
    }
    // Same-file helpers whose returns can't carry their parameters (they
    // return table entries, constants, encoded values): calling one with tool
    // input gives a clean value. Its body is still scanned for sinks.
    for (const [name, f] of file.fns) {
      if (name.startsWith("this.") || !(f.params?.length > 0)) continue;
      const s = new TaintScope(new Set(), []);
      for (const p of f.params) bindingNames(p, s.names);
      s.guards = g.guards;
      s.literalTables = g.literalTables;
      s.encoders = g.encoders;
      s.propagate(f);
      const returns: Node[] = [];
      walk(f.body, (n) => {
        if (isFunction(n) && n !== f) return false;
        if (n.type === "ReturnStatement" && n.argument) returns.push(n.argument);
        return undefined;
      });
      if (f.body && f.body.type !== "BlockStatement") returns.push(f.body);
      if (returns.length === 0) continue; // returns nothing useful; leave as is
      // Conservative: a parameter used inside a callback in the return value
      // (list.map(x => x + param)) counts as carried.
      const viaCallback = (r: Node) => {
        let hit = false;
        walk(r, (n) => {
          if (hit) return false;
          if (isFunction(n)) walk(n.body, (m) => {
            if (m.type === "Identifier" && s.names.has(m.name)) hit = true;
            return undefined;
          });
          return undefined;
        });
        return hit;
      };
      if (returns.every((r) => !s.isTainted(r) && !viaCallback(r))) g.cleanReturners.add(name);
      // A helper that strictly gates its input and returns it is a guard:
      //   function checkedUrl(raw) { const u = new URL(raw); if (!ALLOWED.has(u.hostname)) throw ...; return u; }
      //   function inside(p) { const full = path.resolve(ROOT, p); if (!full.startsWith(ROOT + path.sep)) throw ...; return full; }
      else {
        s.collectStrictGates(f);
        // Returns the gated variable itself (or u.href / u.toString()).
        const returnsGated = (r: Node) => {
          let x = r;
          while (x && (x.type === "AwaitExpression" || x.type === "TSAsExpression" || x.type === "ParenthesizedExpression")) x = x.argument ?? x.expression;
          if (x?.type === "MemberExpression" && !x.computed && x.property?.name === "href") x = x.object;
          if (x?.type === "CallExpression" && calleeName(x) === "toString") x = x.callee.object;
          return x?.type === "Identifier" && s.strict.has(x.name);
        };
        if (s.strict.size > 0 && returns.every(returnsGated)) g.guards.add(name);
        // Returns a strict boolean check of its input:
        //   const isInside = (p) => path.resolve(ROOT, p).startsWith(ROOT + path.sep);
        const resolvedExpr = (x: Node | undefined): boolean => {
          let y = x;
          while (y && (y.type === "AwaitExpression" || y.type === "ParenthesizedExpression")) y = y.argument ?? y.expression;
          if (y?.type === "CallExpression") return /^(resolve|realpath|realpathSync|normalize)$/.test(calleeName(y) ?? "") && s.isTainted(y);
          if (y?.type === "Identifier") return s.names.has(y.name) && resolvedExpr(s.defs.get(y.name));
          return false;
        };
        const isCheck = (r: Node) => r?.type === "CallExpression" && calleeName(r) === "startsWith" && isSepSuffixed(r.arguments?.[0]) && resolvedExpr(r.callee?.object);
        if (returns.every(isCheck)) g.strictCheckers.add(name);
      }
    }
    guardCache.set(file, g);
    return g;
  };

  const scanFn = (tool: string, file: FileCtx, fn: Node, scope: TaintScope, depth: number, via?: string) => {
    if (visited.has(fn) && depth > 0) return;
    visited.add(fn);
    const g = guardsFor(file);
    scope.guards = g.guards;
    scope.checks = g.checks;
    scope.literalTables = g.literalTables;
    scope.encoders = g.encoders;
    scope.cleanReturners = g.cleanReturners;
    scope.strictCheckers = g.strictCheckers;
    scope.sinkKind = sinkKind;
    scope.propagate(fn);
    scope.collectStrictGates(fn);
    const validatedSet = scope.validatedNames(fn);
    walk(fn.body, (n) => {
      if (n.type !== "CallExpression" && n.type !== "NewExpression") return;
      const m = matcher(n, scope, file.code);
      if (m && !scope.strictlyCovered(n.arguments ?? [])) {
        hits.push({
          tool,
          sink: m.sink,
          file: file.rel !== ctx.rel ? file.rel : undefined,
          line: n.loc?.start.line ?? 0,
          text: text(file.code, n),
          path: m.direct && !via ? "direct" : "indirect",
          validated: scope.argsValidated(n.arguments ?? [], validatedSet),
          via,
        });
      }
      const calleeKey =
        n.type === "CallExpression"
          ? n.callee?.type === "Identifier"
            ? n.callee.name
            : (n.callee?.type === "MemberExpression" || n.callee?.type === "OptionalMemberExpression") && n.callee.object?.type === "ThisExpression"
              ? `this.${n.callee.property?.type === "PrivateName" ? `#${n.callee.property.id?.name}` : n.callee.property?.name}`
              : undefined
          : undefined;
      const follow = (target: { fn: Node; file: FileCtx }, toolName: string, viaName: string) => {
        if (target.fn === fn) return;
        const helperTaint = new Set<string>();
        (n.arguments ?? []).forEach((a: Node, i: number) => {
          if (scope.isTainted(a)) bindingNames(target.fn.params?.[i], helperTaint);
        });
        if (helperTaint.size > 0) scanFn(toolName, target.file, target.fn, new TaintScope(helperTaint, []), depth + 1, via ?? viaName);
      };
      if (depth < MAX_HOPS && calleeKey) {
        const target = resolveCallee(file, calleeKey);
        if (target) follow(target, tool, calleeKey.replace(/^this\./, ""));
      }
      // Dispatch tables: handlers[name](args) / handlers.run(args), where
      // `handlers` is an object literal in this file. A computed key could be
      // any entry, so every function in the table is followed, each under its
      // own key as the tool name when called from a single CallTool handler.
      else if (depth < MAX_HOPS && n.type === "CallExpression" && (n.callee?.type === "MemberExpression" || n.callee?.type === "OptionalMemberExpression") && n.callee.object?.type === "Identifier") {
        const table = objectTables(file).get(n.callee.object.name);
        if (table) {
          const wanted = n.callee.computed ? undefined : n.callee.property?.name;
          for (const [key, entry] of table) {
            if (wanted && key !== wanted) continue;
            follow({ fn: entry, file }, tool === "(CallTool handler)" ? key : tool, `${n.callee.object.name}.${key}`);
          }
        }
      }
      return undefined;
    });
  };

  for (const h of findToolHandlers(ctx.ast)) scanFn(h.tool, ctx, h.fn, new TaintScope(new Set(h.tainted), [...h.taintedPaths]), 0);
  return hits;
}

/** True if an expression is tool input written directly into a string
 *  (`cmd ${input}` or "cmd " + input) rather than passed separately. */
export function isInterpolated(expr: Node | undefined, scope: TaintScope): boolean {
  if (!expr) return false;
  if (expr.type === "TemplateLiteral") return expr.expressions.some((e: Node) => scope.isTainted(e));
  if (expr.type === "BinaryExpression" && expr.operator === "+") return scope.isTainted(expr);
  return false;
}
