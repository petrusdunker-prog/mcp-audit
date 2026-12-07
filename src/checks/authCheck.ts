import { readFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import path from "node:path";
import type { Finding } from "../types.js";
import { walkRepo, walkLimitFindings } from "../fileWalk.js";
import { toRelPosix } from "../relPath.js";
import { lineOf } from "../lineOf.js";
import { TEST_PATH as PY_TEST_PATH } from "../secretPatterns.js";
import { analyseNetwork, worseBind, type NetInfo } from "./networkExposure.js";
import { isHandwrittenPythonServer } from "../analysis/pythonTools.js";
import { parseSource } from "../analysis/toolFlow.js";
import { buildModuleScope, type ModuleScope } from "../analysis/moduleConsts.js";

const SOURCE_EXTENSIONS = new Set([".ts", ".js", ".mjs", ".cjs", ".tsx", ".jsx", ".mts", ".cts"]);

// A file only counts as an HTTP endpoint if it actually CREATES a network
// transport or web server. Merely mentioning a class name (a docs page, an
// import map, a type re-export) is not an endpoint.
const HTTP_TRANSPORT_PATTERNS = [
  /new\s+(StreamableHTTPServerTransport|SSEServerTransport|WebStandardStreamableHTTPServerTransport|NodeStreamableHTTPServerTransport|PerRequestHTTPServerTransport)\s*\(/,
  // SDK v2: a ready-made fetch handler for the MCP endpoint.
  /\bcreateMcpHandler\s*\(/,
  /\bexpress\s*\(\s*\)/,
  /\b[Ff]astify\s*\(/,
  /\b(http|https|http2)\.createServer\s*\(/,
  // Bare createServer(app)/createServer((req, res) => ...) from node:http,
  // but not an MCP server's own createServer() factory function.
  /\bcreateServer\s*\(\s*(app|handler|listener|requestListener|\(?\s*req\b|async\s*\(\s*req\b|function\s*\(\s*req\b)/,
  /new\s+Hono\s*\(/,
  /\bMcpAgent\b[^;\n]*\.(serve|serveSSE|mount)\s*\(/,
];

const STDIO_TRANSPORT_PATTERN = /StdioServerTransport/;

// Strong evidence: code that reads or verifies a credential on an INCOMING
// request, or a known auth middleware. A server merely holding an API key
// for some other service (GITHUB_TOKEN for calling GitHub) is not this.
const INBOUND_AUTH_PATTERNS = [
  /req(uest)?\.headers?\b[^;\n]{0,40}authorization/i,
  /req(uest)?\.headers?\b[^;\n]{0,40}x-api-key/i,
  /req(uest)?\.(get|header)\(\s*['"](authorization|x-api-key)['"]/i,
  /headers\.get\(\s*['"](authorization|x-api-key)['"]/i,
  /requireBearerAuth/,
  /mcpAuthRouter/,
  /ProxyOAuthServerProvider|OAuthServerProvider/,
  /\bnew\s+OAuthProvider\s*\(|workers-oauth-provider/,
  /jwt\.verify|jwtVerify|verifyJwt|express-jwt|expressjwt/i,
  /\bpassport\.(authenticate|use)\b/,
  /\bbasicAuth\s*\(/,
  /\bverifyToken\b|\bverifyApiKey\b|\bauthenticate(Request)?\s*\(/,
  /\bclerkMiddleware\b|\bwithAuth\b|\bgetAuth\s*\(/,
];

// Weak signals: auth-ish words that often refer to OUTBOUND credentials.
// They no longer count as "auth found"; they only soften the verdict.
const WEAK_AUTH_PATTERNS = [/authorization/i, /api[_-]?key/i, /oauth/i, /bearer/i, /jsonwebtoken/i];

// A loopback-only bind or an Origin/Host check: a legitimate mitigation for
// a local dev tool, weaker than a credential. Matched in code, not comments.
const NETWORK_RESTRICTION_PATTERNS = [
  /localhostOriginValidation|localhostHostValidation|hostHeaderValidation/,
  /listen\([^)]*['"](127\.0\.0\.1|localhost|::1)['"]/,
  /\b(host|hostname|bind)\s*[:=]\s*['"](127\.0\.0\.1|localhost|::1)['"]/i,
  /allowedOrigins|allowOrigin|validateOrigin|allowedHosts/i,
];

const TEST_PATH = /(^|\/)(test|tests|__tests__|spec|e2e|__mocks__)\//i;
const TEST_FILE = /\.(test|spec)\.[cm]?[jt]sx?$/i;
// Dev-only servers (smoke scripts, mock APIs) are not the product: they
// still count as auth evidence, but are never treated as endpoints.
const DEV_ONLY_PATH = /(^|\/)(dev|scripts|mocks?|__mocks__|fixtures?|__fixtures__)\/|(^|[\/._-])mock[^\/]*\.[cm]?[jt]sx?$/i;

/** Removes // and /* *\/ comments so a "TODO: add authorization" comment
 *  can't count as auth. Leaves "http://" inside strings alone. */
export function stripComments(src: string): string {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "))
    .split("\n")
    .map((line) => line.replace(/(^|[^:"'`\\])\/\/.*$/, "$1"))
    .join("\n");
}

const IMPORT_SPEC = /(?:from\s*|import\s*\(\s*|require\s*\(\s*|import\s+)['"](\.{1,2}\/[^'"]+)['"]/g;

function resolveImport(fromFile: string, spec: string, known: Set<string>): string | undefined {
  const base = path.resolve(path.dirname(fromFile), spec);
  const stem = base.replace(/\.(m|c)?js$/, "");
  const candidates = [base, ...[...SOURCE_EXTENSIONS].map((e) => stem + e), ...[...SOURCE_EXTENSIONS].map((e) => path.join(base, "index" + e))];
  return candidates.find((c) => known.has(c));
}

interface FileInfo {
  rel: string;
  http: boolean;
  stdio: boolean;
  strongAuth: boolean;
  weakAuth: boolean;
  restriction: boolean;
  imports: string[];
  /** Line that creates the HTTP server/transport, when there is one. */
  httpLine?: number;
  net?: NetInfo;
}

/** Files within `depth` import hops of `start`, in either direction, so
 *  auth applied in a parent file (app.use(auth) before mounting routes) or
 *  in an imported middleware file both count for that endpoint. */
function neighbourhood(start: string, graph: Map<string, Set<string>>, depth: number): Set<string> {
  const seen = new Set([start]);
  let frontier = [start];
  for (let d = 0; d < depth; d++) {
    const next: string[] = [];
    for (const f of frontier) for (const n of graph.get(f) ?? []) if (!seen.has(n)) { seen.add(n); next.push(n); }
    frontier = next;
  }
  return seen;
}

async function handwrittenPythonServers(repoPath: string): Promise<{ rel: string; stdio: boolean }[]> {
  const out: { rel: string; stdio: boolean }[] = [];
  const walk = await walkRepo(repoPath, (name) => name.endsWith(".py"));
  for (const file of walk.files) {
    const rel = toRelPosix(repoPath, file);
    if (PY_TEST_PATH.test(rel)) continue;
    try {
      const code = await readFile(file, "utf-8");
      if (isHandwrittenPythonServer(code)) out.push({ rel, stdio: /\bsys\.stdin\b/.test(code) });
    } catch {
      /* unreadable */
    }
  }
  return out;
}

/**
 * Heuristic, static check, done per HTTP endpoint file:
 *  - comments and test files are ignored
 *  - "auth found" needs code that checks credentials on incoming requests
 *    (or a known auth middleware) within two import hops of the file that
 *    sets up the HTTP transport
 *  - each endpoint gets its own verdict, so one protected server in a
 *    monorepo can't hide an unprotected sibling
 * stdio-only servers are not applicable: their trust boundary is who can
 * launch the process, not a network credential.
 */
export async function checkAuth(repoPath: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  const walk = await walkRepo(repoPath, (name) => SOURCE_EXTENSIONS.has(path.extname(name)));
  findings.push(...walkLimitFindings("auth", "Auth check", repoPath, walk));
  const files = walk.files.filter((f) => {
    const rel = toRelPosix(repoPath, f);
    return !TEST_PATH.test(rel) && !TEST_FILE.test(rel);
  });

  if (files.length === 0) {
    return [
      ...findings,
      {
        id: "auth.no-js-ts-source",
        severity: "info",
        title: "No JS/TS source files found — not a clean result",
        detail: `No non-test .ts/.js files found under ${repoPath}. This server may be written in another language (e.g. Python or Go) that this scanner doesn't analyze yet — this is a scope gap, not a finding that the server is safe.`,
      },
    ];
  }

  const known = new Set(files.map((f) => path.resolve(f)));
  const info = new Map<string, FileInfo>();
  // Imported modules, for hosts kept in a config file. Read once, on demand.
  const scopes = new Map<string, ModuleScope | undefined>();
  const loaderFor = (from: string): ModuleScope["load"] => (spec) => {
    if (!spec.startsWith(".")) return undefined;
    const target = resolveImport(from, spec, known);
    if (!target) return undefined;
    if (!scopes.has(target)) {
      let scope: ModuleScope | undefined;
      try {
        const ast = parseSource(readFileSync(target, "utf-8"), target);
        if (ast) scope = buildModuleScope(ast, loaderFor(target));
      } catch {
        /* unreadable: the host stays unresolved */
      }
      scopes.set(target, scope);
    }
    return scopes.get(target);
  };
  for (const file of files) {
    let raw: string;
    try {
      raw = await readFile(file, "utf-8");
    } catch {
      continue;
    }
    const code = stripComments(raw);
    const abs = path.resolve(file);
    const imports: string[] = [];
    for (const m of code.matchAll(IMPORT_SPEC)) {
      const target = resolveImport(abs, m[1], known);
      if (target) imports.push(target);
    }
    const httpMatch = HTTP_TRANSPORT_PATTERNS.map((p) => p.exec(code)).find((m) => m !== null);
    info.set(abs, {
      rel: toRelPosix(repoPath, file),
      http: httpMatch !== undefined,
      httpLine: httpMatch ? lineOf(code, httpMatch.index) : undefined,
      net: httpMatch || /\.listen\s*\(|cors\s*\(|Access-Control-Allow-Origin/i.test(code) ? analyseNetwork(raw, file, code, loaderFor(abs)) : undefined,
      stdio: STDIO_TRANSPORT_PATTERN.test(code),
      strongAuth: INBOUND_AUTH_PATTERNS.some((p) => p.test(code)),
      weakAuth: WEAK_AUTH_PATTERNS.some((p) => p.test(code)),
      restriction: NETWORK_RESTRICTION_PATTERNS.some((p) => p.test(code)),
      imports,
    });
  }

  const graph = new Map<string, Set<string>>();
  for (const [file, fi] of info) {
    for (const imp of fi.imports) {
      if (!graph.has(file)) graph.set(file, new Set());
      if (!graph.has(imp)) graph.set(imp, new Set());
      graph.get(file)!.add(imp);
      graph.get(imp)!.add(file);
    }
  }

  const endpoints = [...info.entries()].filter(([, fi]) => fi.http && !DEV_ONLY_PATH.test(fi.rel));
  const usesStdio = [...info.values()].some((fi) => fi.stdio);

  if (endpoints.length === 0 && usesStdio) {
    findings.push({
      id: "auth.stdio-only",
      severity: "info",
      title: "stdio-only transport — auth check not applicable",
      detail:
        "Only a stdio transport (StdioServerTransport) was found. There's no network listener here, so the trust boundary is who can spawn the process, not a network credential.",
    });
    return findings;
  }

  if (endpoints.length === 0) {
    const py = await handwrittenPythonServers(repoPath);
    if (py.length > 0) {
      const stdio = py.every((p) => p.stdio);
      findings.push({
        id: "auth.python-handwritten",
        severity: "info",
        title: `Hand-written Python MCP server in ${py[0].rel}${stdio ? " (reads stdin)" : ""}: auth not analysed`,
        detail: `${py.map((p) => p.rel).slice(0, 5).join(", ")} answer(s) the MCP protocol without an SDK. ${
          stdio ? "It reads requests from stdin, where the trust boundary is who can start the process, but any network listener it also opens was not checked." : "How it receives requests, and whether it checks a credential, was not analysed."
        } This is a scope gap, not a finding that the server is safe.`,
        location: { file: py[0].rel },
      });
      return findings;
    }
    findings.push({
      id: "auth.transport-unknown",
      severity: "info",
      title: "Could not determine transport type",
      detail:
        "No recognizable MCP transport setup (stdio or HTTP/SSE) was found in non-test source. Either this scanner doesn't understand this server's structure yet, or this isn't an MCP server entrypoint.",
    });
    return findings;
  }

  const netFindings: Finding[] = [];
  const multi = endpoints.length > 1;
  for (const [file, fi] of endpoints) {
    const nearForNet = [...neighbourhood(file, graph, 2)].map((f) => info.get(f)!).filter(Boolean);
    const authedForNet = nearForNet.some((n) => n.strongAuth);
    // The bind lives in this file, or (handler mounted elsewhere) in a
    // connected file that starts the server.
    let bind = fi.net?.bind ?? "unknown";
    let bindLine = fi.net?.bindLine;
    let bindFile = fi.rel;
    if (bind === "unknown") {
      for (const n of nearForNet) {
        if (n.net && worseBind(n.net.bind, bind) !== bind) {
          bind = n.net.bind;
          bindLine = n.net.bindLine;
          bindFile = n.rel;
        }
      }
    }
    const rebinding = nearForNet.some((n) => n.net?.rebindingProtection);
    const mcp = nearForNet.some((n) => n.net?.mcpTransport);
    const cors = nearForNet.find((n) => n.net?.corsAnyOrigin);
    const originChecked = nearForNet.some((n) => n.net?.originProtection);
    const sfx = endpoints.length > 1 ? `.${fi.rel}` : "";
    if (!authedForNet && bind === "all") {
      netFindings.push({
        id: `net.all-interfaces${sfx}`,
        severity: "high",
        confidence: "high",
        title: `HTTP endpoint ${fi.rel} listens on every network interface with no authentication`,
        detail: `${bindFile}:${bindLine ?? "?"} starts the server without a loopback host (listen(port) with no host, 0.0.0.0 or ::, or a HOST setting that defaults to one of them, means every interface in Node). Anyone on the same Wi-Fi or network, or the internet if the port is reachable, can call its tools. Bind to 127.0.0.1 for local use, or add authentication.`,
        location: { file: bindFile, line: bindLine },
      });
    }
    if (!authedForNet && mcp && (bind === "loopback" || bind === "unknown") && !rebinding) {
      netFindings.push({
        id: `net.dns-rebinding${sfx}`,
        severity: "medium",
        confidence: "medium",
        title: `MCP endpoint ${fi.rel} has no Host/Origin check (DNS rebinding)`,
        detail: `Even bound to localhost, a website open in your browser can reach this server through DNS rebinding unless it checks the Host or Origin header, and there's no authentication to stop it. Turn on the SDK's protection (enableDnsRebindingProtection: true with allowedHosts), or use its localhostHostValidation middleware.`,
        location: { file: fi.rel, line: fi.httpLine },
      });
    }
    if (!authedForNet && cors && !originChecked) {
      netFindings.push({
        id: `net.cors-any-origin${sfx}`,
        severity: "medium",
        confidence: "high",
        title: `HTTP endpoint ${fi.rel} allows requests from any website (CORS *)`,
        detail: `${cors.rel}:${cors.net?.corsLine ?? "?"} sets CORS to allow every origin, and the endpoint needs no authentication, so any web page can call it and read the response. Restrict origin to the sites that need it.`,
        location: { file: cors.rel, line: cors.net?.corsLine },
      });
    }

    const near = [...neighbourhood(file, graph, 2)].map((f) => info.get(f)!).filter(Boolean);
    const authFiles = near.filter((n) => n.strongAuth).map((n) => n.rel);
    // A bind address or Origin check protects only the listener in the
    // same file, so restriction evidence must come from the endpoint file
    // itself. Auth middleware may live in a connected file.
    const restrictFiles = fi.restriction ? [fi.rel] : [];
    const weak = near.some((n) => n.weakAuth);
    const suffix = multi ? `.${fi.rel}` : "";
    const where = `HTTP endpoint ${fi.rel}`;
    const list = (xs: string[]) => `${xs.slice(0, 5).join(", ")}${xs.length > 5 ? ", ..." : ""}`;

    if (authFiles.length > 0) {
      findings.push({
        id: `auth.http-auth-pattern-found${suffix}`,
        severity: "info",
        title: `Inbound auth code found for ${where}`,
        detail: `Code that checks credentials on incoming requests was found in: ${list(authFiles)}. That doesn't guarantee it's applied to every route, so a manual look is still recommended.${
          bind === "all" ? ` It listens on every network interface by default (${bindFile}:${bindLine ?? "?"}), so that check is all that protects it from others on the network. Bind to 127.0.0.1 if only this computer needs it.` : ""
        }`,
        location: { file: fi.rel, line: fi.httpLine },
      });
    } else if (restrictFiles.length > 0) {
      findings.push({
        id: `auth.http-network-restriction-only${suffix}`,
        severity: "medium",
        title: `${where} is restricted (loopback/origin), but requires no credential`,
        detail: `Found loopback-bind or Origin/Host validation in: ${list(restrictFiles)}. That's a legitimate pattern for a local-only dev tool, but nothing checks a token/API key/OAuth on incoming requests. If the bind address is ever widened beyond loopback (e.g. a HOST env var), it becomes reachable with zero authentication.`,
        location: { file: fi.rel, line: fi.httpLine },
      });
    } else if (weak) {
      findings.push({
        id: `auth.http-auth-unclear${suffix}`,
        severity: "medium",
        title: `${where}: no inbound auth check found (only auth-related words)`,
        detail: "Nearby code mentions API keys, OAuth or Authorization, but none of it reads a credential from incoming requests. These are often keys this server uses to call OTHER services, which don't protect the server itself. Verify that requests to this endpoint are authenticated.",
        location: { file: fi.rel, line: fi.httpLine },
      });
    } else {
      findings.push({
        id: `auth.http-no-auth-pattern${suffix}`,
        severity: "high",
        title: `${where} has no authentication or restriction pattern`,
        detail:
          "This file sets up an HTTP/SSE listener, and no inbound auth code (Authorization header check, API key check, OAuth, JWT) and no loopback/Origin restriction was found in it or the files it's connected to. This is a heuristic, not a guarantee — verify manually before treating it as confirmed.",
        location: { file: fi.rel, line: fi.httpLine },
      });
    }
  }

  // Don't stack a second HIGH on an endpoint already reported as having no
  // auth at all: add the bind detail to that finding instead.
  const seenNet = new Set<string>();
  for (const nf of netFindings) {
    const key = `${nf.id.split(".").slice(0, 2).join(".")}|${nf.location?.file}|${nf.location?.line}`;
    if (seenNet.has(key)) continue;
    seenNet.add(key);
    if (!nf.id.startsWith("net.all-interfaces")) {
      findings.push(nf);
      continue;
    }
    const endpointFile = nf.title.match(/^HTTP endpoint (\S+) /)?.[1];
    const noAuth = findings.find((f) => f.id.startsWith("auth.http-no-auth-pattern") && f.location?.file === endpointFile);
    if (noAuth) noAuth.detail += ` It also listens on every network interface (${nf.location?.file}:${nf.location?.line ?? "?"}), so anyone on the same network can reach it.`;
    else findings.push(nf);
  }
  return findings;
}
