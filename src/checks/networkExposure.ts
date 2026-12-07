import { parseSource, walk, calleeName, type Node } from "../analysis/toolFlow.js";
import { buildModuleScope, resolveConst, type ModuleScope } from "../analysis/moduleConsts.js";

export type Bind = "all" | "configurable" | "specific" | "loopback" | "unknown";

export interface NetInfo {
  bind: Bind;
  bindLine?: number;
  /** Host/Origin header checks, the SDK's DNS-rebinding protection, or an
   *  allowedHosts/allowedOrigins list. */
  rebindingProtection: boolean;
  /** An Origin check specifically: it also stops cross-site reads, which a
   *  Host-only check doesn't, so it cancels a CORS * finding. */
  originProtection: boolean;
  corsAnyOrigin: boolean;
  corsLine?: number;
  /** Serves an MCP transport (not just some unrelated HTTP endpoint). */
  mcpTransport: boolean;
}

const RANK: Record<Bind, number> = { all: 4, configurable: 3, specific: 2, loopback: 1, unknown: 0 };
export const worseBind = (a: Bind, b: Bind): Bind => (RANK[a] >= RANK[b] ? a : b);

function classifyHost(v: string): Bind {
  const h = v.trim().toLowerCase();
  if (h === "" || h === "0.0.0.0" || h === "::" || h === "[::]") return "all";
  if (h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]") return "loopback";
  if (h.startsWith("/") || h.startsWith("\\\\.\\pipe")) return "loopback"; // unix socket / named pipe
  return "specific";
}

function hostFromExpr(e: Node | undefined, scope: ModuleScope, depth = 0): Bind | undefined {
  if (!e) return undefined;
  if (e.type === "StringLiteral") return classifyHost(e.value);
  if (e.type === "TemplateLiteral" && e.expressions.length === 0) return classifyHost(e.quasis.map((q: Node) => q.value.cooked).join(""));
  if (e.type === "ArrowFunctionExpression" || e.type === "FunctionExpression") return undefined;
  if (e.type === "LogicalExpression") {
    // process.env.HOST || "127.0.0.1": configurable. But when the default is
    // every interface, that's what people who set nothing get.
    if (e.operator !== "&&" && hostFromExpr(e.right, scope, depth + 1) === "all") return "all";
    return "configurable";
  }
  // HOST or config.host: follow the constant, also into an imported file.
  const r = depth < 5 ? resolveConst(e, scope) : undefined;
  if (r) return hostFromExpr(r.node, r.scope, depth + 1);
  return "configurable";
}

const REBINDING = /enableDnsRebindingProtection\s*:\s*true|allowedHosts|allowedOrigins|localhostHostValidation|hostHeaderValidation|localhostOriginValidation|validateOrigin|validateHost|req(uest)?\.headers?(\.|\[\s*['"])(host|origin)\b|headers\.get\(\s*['"](host|origin)['"]/i;
const ORIGIN_CHECK = /localhostOriginValidation|validateOrigin|allowedOrigins|req(uest)?\.headers?(\.|\[\s*['"])origin\b|headers\.get\(\s*['"]origin['"]/i;
const MCP_TRANSPORT = /new\s+(StreamableHTTPServerTransport|SSEServerTransport|WebStandardStreamableHTTPServerTransport|NodeStreamableHTTPServerTransport|PerRequestHTTPServerTransport)\b|\bMcpAgent\b|createMcpHandler|mcpHandler\s*\(/;

/** Where a file's HTTP server listens, and whether it guards against DNS
 *  rebinding and cross-origin reads. */
/** `stripped` is the same code with comments removed, used for the
 *  pattern checks so a "// TODO: allowedHosts" comment doesn't count. */
export function analyseNetwork(code: string, file: string, stripped: string = code, load: ModuleScope["load"] = () => undefined): NetInfo {
  const info: NetInfo = { bind: "unknown", rebindingProtection: REBINDING.test(stripped), originProtection: ORIGIN_CHECK.test(stripped), corsAnyOrigin: false, mcpTransport: MCP_TRANSPORT.test(stripped) };
  const ast = parseSource(code, file);
  if (!ast) return info;
  const scope = buildModuleScope(ast, load);
  const usesServe = /@hono\/node-server|Bun\.serve/.test(code);
  // A bare listen(port) next to an explicit loopback listen in the same file
  // is usually a wrapper around it: listen: (p) => server.listen(p, "127.0.0.1").
  let bareBind: { line?: number } | undefined;
  let explicitLoopback = false;

  walk(ast, (n) => {
    if (n.type !== "CallExpression") return;
    const name = calleeName(n);
    const args: Node[] = n.arguments ?? [];
    const line = n.loc?.start.line;
    const setBind = (b: Bind) => {
      if (RANK[b] > RANK[info.bind]) {
        info.bind = b;
        info.bindLine = line;
      }
    };

    if (name === "listen" && n.callee?.type === "MemberExpression") {
      const a0 = args[0];
      if (a0?.type === "ObjectExpression") {
        const hostProp = (a0.properties ?? []).find((p: Node) => p.key?.name === "host" || p.key?.name === "hostname");
        setBind(hostProp ? hostFromExpr(hostProp.value, scope) ?? "all" : "all");
      } else if (a0?.type === "StringLiteral" && !/^\d+$/.test(a0.value)) {
        setBind(classifyHost(a0.value)); // listen("/tmp/x.sock")
      } else {
        // listen(port) / listen(port, cb): Node binds every interface.
        const b = hostFromExpr(args[1], scope);
        if (b === undefined) bareBind ??= { line };
        else {
          if (b === "loopback") explicitLoopback = true;
          setBind(b);
        }
      }
    }
    if (usesServe && name === "serve" && args[0]?.type === "ObjectExpression") {
      const hostProp = (args[0].properties ?? []).find((p: Node) => p.key?.name === "hostname" || p.key?.name === "host");
      setBind(hostProp ? hostFromExpr(hostProp.value, scope) ?? "all" : "all");
    }
    if (name === "cors") {
      const opt = args[0];
      const originProp = opt?.type === "ObjectExpression" ? (opt.properties ?? []).find((p: Node) => p.key?.name === "origin") : undefined;
      const anyOrigin =
        !opt ||
        (opt.type === "ObjectExpression" && !originProp) ||
        (originProp && ((originProp.value?.type === "StringLiteral" && originProp.value.value === "*") || (originProp.value?.type === "BooleanLiteral" && originProp.value.value === true)));
      if (anyOrigin) {
        info.corsAnyOrigin = true;
        info.corsLine ??= line;
      }
    }
    if ((name === "setHeader" || name === "header" || name === "set" || name === "append") && args[0]?.type === "StringLiteral" && /^access-control-allow-origin$/i.test(args[0].value) && args[1]?.type === "StringLiteral" && args[1].value === "*") {
      info.corsAnyOrigin = true;
      info.corsLine ??= line;
    }
    return undefined;
  });
  if (bareBind && !explicitLoopback && RANK.all > RANK[info.bind]) {
    info.bind = "all";
    info.bindLine = bareBind.line;
  }
  return info;
}
