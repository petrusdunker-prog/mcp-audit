import { walk, isFunction, type Node } from "./toolFlow.js";

/** Top-level constants of one module, and where its imports come from. Only
 *  `const` counts: a `let` may have changed by the time it's used. */
export interface ModuleScope {
  consts: Map<string, Node>;
  imports: Map<string, { spec: string; imported: string }>;
  /** Where a function or block binds the same name again: [start, end]. */
  shadowed: Map<string, [number, number][]>;
  /** Loads the module an import in this file points to. */
  load: (spec: string) => ModuleScope | undefined;
}

export interface Resolved {
  node: Node;
  scope: ModuleScope;
}

export function buildModuleScope(ast: Node, load: ModuleScope["load"]): ModuleScope {
  const scope: ModuleScope = { consts: new Map(), imports: new Map(), shadowed: new Map(), load };
  const topLevel = new Set<Node>();
  for (const st of (ast.program?.body ?? ast.body ?? []) as Node[]) {
    if (st.type === "ImportDeclaration") {
      for (const sp of st.specifiers ?? []) {
        const imported = sp.type === "ImportSpecifier" ? sp.imported?.name ?? sp.imported?.value : sp.type === "ImportDefaultSpecifier" ? "default" : "*";
        scope.imports.set(sp.local.name, { spec: st.source.value, imported });
      }
      continue;
    }
    if (st.type === "ExportDefaultDeclaration") scope.consts.set("default", st.declaration);
    const decl = st.type === "ExportNamedDeclaration" ? st.declaration : st;
    if (decl?.type !== "VariableDeclaration") continue;
    for (const d of decl.declarations as Node[]) {
      topLevel.add(d);
      if (decl.kind === "const" && d.id?.type === "Identifier" && d.init) scope.consts.set(d.id.name, d.init);
    }
  }
  type Range = [number, number];
  const bind = (pattern: unknown, range: Range) =>
    walk(pattern, (n) => {
      if (n.type !== "Identifier") return undefined;
      const list = scope.shadowed.get(n.name);
      if (list) list.push(range);
      else scope.shadowed.set(n.name, [range]);
      return undefined;
    });
  // Each binding hides the module's constant only inside its own function
  // (parameters, var) or block (let, const).
  const program: Node = ast.program ?? ast;
  const all: Range = [0, Number.MAX_SAFE_INTEGER];
  const todo: { n: Node; fn: Range; block: Range; kind?: string }[] = [{ n: program, fn: all, block: all }];
  while (todo.length > 0) {
    const cur = todo.pop()!;
    const { n } = cur;
    let { fn, block } = cur;
    const range: Range = [n.start ?? 0, n.end ?? Number.MAX_SAFE_INTEGER];
    if (isFunction(n)) {
      if (n.type === "FunctionDeclaration" && n.id && block !== all) bind(n.id, block);
      fn = block = range;
      bind(n.params, range);
    } else if (/^(BlockStatement|SwitchStatement|CatchClause|For\w*Statement)$/.test(n.type)) {
      block = range;
      if (n.type === "CatchClause" && n.param) bind(n.param, range);
    }
    if (n.type === "VariableDeclarator" && !topLevel.has(n)) bind(n.id, cur.kind === "var" ? fn : block);
    for (const key of Object.keys(n)) {
      if (key === "loc" || key.endsWith("Comments")) continue;
      const v = n[key];
      for (const c of Array.isArray(v) ? v : [v]) {
        if (c && typeof c === "object" && typeof c.type === "string") todo.push({ n: c, fn, block, kind: n.type === "VariableDeclaration" ? n.kind : undefined });
      }
    }
  }
  return scope;
}

const unwrap = (n: Node): Node => (/^TS(As|Satisfies|NonNull)Expression$/.test(n.type) ? unwrap(n.expression) : n);

const isShadowed = (id: Node, scope: ModuleScope): boolean => {
  const at = id.start ?? 0;
  return (scope.shadowed.get(id.name) ?? []).some(([from, to]) => at >= from && at < to);
};

function lookup(id: Node, scope: ModuleScope): Resolved | undefined {
  const name: string = id.name;
  if (isShadowed(id, scope)) return undefined;
  const own = scope.consts.get(name);
  if (own) return { node: unwrap(own), scope };
  const imp = scope.imports.get(name);
  if (!imp || imp.imported === "*") return undefined;
  const other = scope.load(imp.spec);
  const node = other?.consts.get(imp.imported);
  return other && node ? { node: unwrap(node), scope: other } : undefined;
}

/** What `HOST`, `config.host` or `ns.HOST` was set to, one step back. */
export function resolveConst(e: Node, scope: ModuleScope): Resolved | undefined {
  if (e.type === "Identifier") return lookup(e, scope);
  if (e.type !== "MemberExpression" || e.computed || e.object?.type !== "Identifier") return undefined;
  const key: string = e.property?.name;
  const imp = scope.imports.get(e.object.name);
  if (imp?.imported === "*" && !isShadowed(e.object, scope)) {
    const other = scope.load(imp.spec);
    const node = other?.consts.get(key);
    return other && node ? { node: unwrap(node), scope: other } : undefined;
  }
  const obj = lookup(e.object, scope);
  if (obj?.node.type !== "ObjectExpression") return undefined;
  const prop = (obj.node.properties ?? []).find((p: Node) => p.type === "ObjectProperty" && !p.computed && (p.key?.name ?? p.key?.value) === key);
  return prop ? { node: unwrap(prop.value), scope: obj.scope } : undefined;
}
