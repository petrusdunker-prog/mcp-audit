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
 *    dispatcher for all tools; input is request.params.arguments)
 * The name may be a string or a constant; handlers may be wrapped in calls.
 */
export function findToolHandlers(ast: Node): ToolHandler[] {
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
      if (tainted.size === 0) return;
      handlers.push({ tool: toolName, fn, tainted, taintedPaths: [] });
    } else if (name === "setRequestHandler" && args.length >= 2 && memberPath(args[0])?.endsWith("CallToolRequestSchema")) {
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
  walk(fn.body, (n) => {
    if (n.type !== "CallExpression") return undefined;
    const name = calleeName(n);
    if (name === "relative") relative = true;
    if (name === "resolve" || name === "realpath" || name === "realpathSync" || name === "normalize") resolves = true;
    if (name === "startsWith") {
      const a = n.arguments?.[0];
      const lit = stringValue(a) ?? (a?.type === "BinaryExpression" ? stringValue(a.left) : undefined);
      if (lit !== undefined && lit.startsWith("..")) dotdot = true;
      else if (a && a.type !== "StringLiteral" && a.type !== "TemplateLiteral") prefix = true;
    }
    return undefined;
  });
  if (relative && dotdot) return "strict";
  if (resolves && prefix) return "prefix";
  return undefined;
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
  constructor(public names: Set<string>, public paths: string[]) {}

  /** A call whose result is clean: a sanitiser or strict guard, or
   *  list.map(x => guard(x)). */
  private cleans(call: Node): boolean {
    const name = calleeName(call);
    if (!name) return false;
    if (SANITIZER.test(name) || this.guards.has(name)) return true;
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
        if (n.type === "AssignmentExpression" && this.isTainted(n.right)) record(n.left, n.right);
        // for (const x of taintedList)
        if ((n.type === "ForOfStatement" || n.type === "ForInStatement") && this.isTainted(n.right)) {
          const left = n.left?.type === "VariableDeclaration" ? n.left.declarations?.[0]?.id : n.left;
          bindingNames(left, this.names);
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

/**
 * Runs `matcher` over every call inside each tool handler, following tool
 * input into helper functions: same-file ones, and ones imported from other
 * files through relative imports (up to two hops).
 */
export function findSinks(ctx: FileCtx, matcher: SinkMatcher, load?: ImportLoader): SinkHit[] {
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
  const guardCache = new Map<FileCtx, { guards: Set<string>; checks: Set<string> }>();
  const guardsFor = (file: FileCtx) => {
    let g = guardCache.get(file);
    if (g) return g;
    g = { guards: new Set<string>(), checks: new Set<string>() };
    const names = new Set([...file.fns.keys(), ...file.imports.keys()]);
    for (const name of names) {
      const target = resolveCallee(file, name);
      const kind = target && pathGuardKind(target.fn);
      if (kind === "strict") g.guards.add(name);
      else if (kind === "prefix") g.checks.add(name);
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
    scope.propagate(fn);
    const validatedSet = scope.validatedNames(fn);
    walk(fn.body, (n) => {
      if (n.type !== "CallExpression" && n.type !== "NewExpression") return;
      const m = matcher(n, scope, file.code);
      if (m) {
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
      if (depth < MAX_HOPS && calleeKey) {
        const target = resolveCallee(file, calleeKey);
        if (target && target.fn !== fn) {
          const helperTaint = new Set<string>();
          (n.arguments ?? []).forEach((a: Node, i: number) => {
            if (scope.isTainted(a)) bindingNames(target.fn.params?.[i], helperTaint);
          });
          if (helperTaint.size > 0) scanFn(tool, target.file, target.fn, new TaintScope(helperTaint, []), depth + 1, via ?? calleeKey.replace(/^this\./, ""));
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
