import { readFile } from "node:fs/promises";
import { existsSync, readFileSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
import path from "node:path";
import type { Finding, Severity } from "../types.js";
import { walkRepo } from "../fileWalk.js";
import { toRelPosix } from "../relPath.js";
import { TEST_PATH } from "../secretPatterns.js";
import { checkToolAnnotations, type AnnotatedTool } from "./annotationCheck.js";
import { checkToxicFlows, type FlowTool, type Leg } from "./toxicFlowCheck.js";
import { scanTextForInjection } from "./injectionCheck.js";
import { parsePythonDefs, isHandwrittenPythonServer, type PyTool } from "../analysis/pythonTools.js";
import { findPythonSinks } from "../analysis/pythonFlow.js";
import { findGoSinks, goToolMeta } from "../analysis/goFlow.js";
import { findToolMeta, toolCodeEffects, parseSource, findSinks, buildFileCtx, calleeName, memberPath, isInterpolated, type Node, type SinkMatcher, type SinkHit, type TaintScope, type FileCtx } from "../analysis/toolFlow.js";

const SOURCE_EXT = new Set([".ts", ".js", ".mjs", ".cjs", ".tsx", ".jsx", ".mts", ".cts"]);
const DEV_ONLY = /(^|\/)(dev|scripts|mocks?|__mocks__|examples?)\/|\.examples?\.[cm]?[jt]sx?$/i;
const HAS_TOOLS = /registerTool\s*\(|\.tool\s*\(|CallToolRequestSchema|setRequestHandler\s*\(\s*['"`]tools\/call/;

/** The prompt-injection checks, run on a tool description read from source. */
function descriptionFindings(tool: string, description: string, location: { file: string; line?: number }): Finding[] {
  return scanTextForInjection(description, `Tool "${tool}" description`, `tool.${tool}`).map((f) => ({ ...f, location }));
}

// ------------------------------------------------------------- imports
/** Local names bound to a module's exports in this file: named imports
 *  (`import { exec as run }`), destructured requires, and promisify()
 *  aliases (`const execAsync = promisify(exec)`). A bare call only counts
 *  as a sink if its name is one of these, so a local helper that happens to
 *  be called truncate() or exec() isn't mistaken for the real thing. */
const importCache = new Map<string, Map<string, string>>();
/** local name -> original export name */
function importedNames(code: string, mod: RegExp, key: string): Map<string, string> {
  const ck = key + ":" + code.length + ":" + code.slice(0, 64);
  const hit = importCache.get(ck);
  if (hit) return hit;
  const names = new Map<string, string>();
  const modSrc = mod.source;
  for (const m of code.matchAll(new RegExp(String.raw`import\s*(?:type\s+)?\{([^}]*)\}\s*from\s*['"](?:${modSrc})['"]`, "g"))) {
    for (const part of m[1].split(",")) {
      const [orig, alias] = part.trim().replace(/^type\s+/, "").split(/\s+as\s+/);
      if (orig) names.set((alias ?? orig).trim(), orig.trim());
    }
  }
  for (const m of code.matchAll(new RegExp(String.raw`(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*['"](?:${modSrc})['"]\s*\)`, "g"))) {
    for (const part of m[1].split(",")) {
      const [orig, alias] = part.trim().split(/\s*:\s*/);
      if (orig) names.set((alias ?? orig).trim(), orig.trim());
    }
  }
  for (const m of code.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*(?:util\.)?promisify\(\s*(?:[\w.]+\.)?(\w+)\s*\)/g)) {
    const orig = names.get(m[2]) ?? m[2];
    if (names.has(m[2]) || /^(exec|execFile|spawn)$/.test(m[2])) names.set(m[1], orig);
  }
  importCache.set(ck, names);
  return names;
}
const CP_MODULE = /(?:node:)?child_process/;
const FS_MODULE = /(?:node:)?fs(?:\/promises)?|fs-extra/;

// ---------------------------------------------------------------- command
const EXEC_IDENT = /^(exec|execSync|execAsync|execPromise|execP|pexec|execPromisified)$/;
const CHILD_PROCESS_OBJ = /(^|\.)(child_?process|cp|childProcess)$/i;
const SPAWN_NAMES = new Set(["spawn", "spawnSync", "execFile", "execFileSync", "fork"]);
const VM_NAMES = new Set(["runInNewContext", "runInThisContext", "runInContext", "compileFunction"]);
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"]);

function hasShellTrue(args: Node[]): boolean {
  return args.some(
    (a) =>
      a?.type === "ObjectExpression" &&
      (a.properties ?? []).some((p: Node) => p.key?.name === "shell" && !(p.value?.type === "BooleanLiteral" && p.value.value === false))
  );
}

const commandMatcher: SinkMatcher = (call: Node, scope: TaintScope, code: string) => {
  const importsChildProcess = /child_process/.test(code);
  {
    const args: Node[] = call.arguments ?? [];
    if (call.type === "NewExpression") {
      if (call.callee?.type === "Identifier" && call.callee.name === "Function" && args.some((a) => scope.isTainted(a))) {
        return { sink: "new Function(...)", direct: true };
      }
      if (memberPath(call.callee)?.endsWith("Script") && /\bvm\b/.test(code) && scope.isTainted(args[0])) return { sink: "new vm.Script(...)", direct: true };
      return undefined;
    }
    const name = calleeName(call);
    if (!name) return undefined;

    if (name === "eval" && call.callee.type === "Identifier" && scope.isTainted(args[0])) return { sink: "eval(...)", direct: true };
    if (VM_NAMES.has(name) && /\bvm\b/.test(code) && scope.isTainted(args[0])) return { sink: `vm.${name}(...)`, direct: true };

    if (!importsChildProcess && !/execa|shelljs/.test(code)) return undefined;

    const isMember = call.callee.type === "MemberExpression";
    const objPath = isMember ? memberPath(call.callee.object) : undefined;
    // For a bare call, the name it was imported under (spawn as sp -> spawn;
    // promisify(exec) aliases map back to exec).
    const cpOrig = isMember ? name : importedNames(code, CP_MODULE, "cp").get(name);
    const fromChildProcess = isMember ? objPath !== undefined && CHILD_PROCESS_OBJ.test(objPath) : cpOrig !== undefined;
    const base = cpOrig ?? name;

    const execLike = EXEC_IDENT.test(base) || base === "exec" || base === "execSync";
    if (execLike && fromChildProcess && importsChildProcess && scope.isTainted(args[0])) {
      return { sink: `${name}(...)`, direct: isInterpolated(args[0], scope) };
    }
    if (SPAWN_NAMES.has(base) && fromChildProcess && importsChildProcess) {
      if (hasShellTrue(args) && args.some((a) => scope.isTainted(a))) return { sink: `${name}(..., { shell: true })`, direct: isInterpolated(args[0], scope) };
      // spawn("sh", ["-c", input]) is a shell even without shell: true.
      const prog = args[0]?.type === "StringLiteral" ? String(args[0].value).toLowerCase() : "";
      if (SHELLS.has(prog.replace(/^.*[\\/]/, "")) && args[1]?.type === "ArrayExpression" && (args[1].elements ?? []).some((e: Node) => scope.isTainted(e))) {
        return { sink: `${name}("${args[0].value}", [...])`, direct: (args[1].elements ?? []).some((e: Node) => isInterpolated(e, scope)) };
      }
      if (scope.isTainted(args[0])) return { sink: `${name}(<program from tool input>)`, direct: false };
    }
    if ((name === "execaCommand" || name === "execaCommandSync") && scope.isTainted(args[0])) return { sink: `${name}(...)`, direct: isInterpolated(args[0], scope) };
    if ((name === "execa" || name === "execaSync") && scope.isTainted(args[0])) return { sink: `${name}(<program from tool input>)`, direct: false };
    if (name === "exec" && objPath === "shell" && /shelljs/.test(code) && scope.isTainted(args[0])) return { sink: "shell.exec(...)", direct: isInterpolated(args[0], scope) };
    return undefined;
  }
};

// ---------------------------------------------------------- filesystem
const FS_READ = new Set([
  "readFile", "readFileSync", "createReadStream", "readdir", "readdirSync", "opendir", "readJson", "readJSON", "readJsonSync",
  "readlink", "readlinkSync", "open", "openSync", "watch", "watchFile", "readJSONSync", "cp", "cpSync",
]);
const FS_WRITE = new Set([
  "writeFile", "writeFileSync", "appendFile", "appendFileSync", "createWriteStream", "unlink", "unlinkSync", "rm", "rmSync",
  "rmdir", "rmdirSync", "rename", "renameSync", "copyFile", "copyFileSync", "truncate", "truncateSync",
  "chmod", "chmodSync", "symlink", "symlinkSync", "outputFile", "outputJson", "writeJson", "writeJSON", "remove", "removeSync",
  "move", "moveSync", "copy", "copySync", "emptyDir", "ensureFile",
]);
// Creating folders: a real but much smaller risk than writing or deleting files.
const FS_MKDIR = new Set(["mkdir", "mkdirSync", "ensureDir", "ensureDirSync", "mkdirp", "mkdirs"]);
const FS_OBJ = /(^|\.)(fs|fsp|fsPromises|promises|fse|fsExtra|fsx|fileSystem)$/;
const FS_IMPORT = /from\s+['"](node:)?fs(\/promises)?['"]|require\(\s*['"](node:)?fs(\/promises)?['"]\s*\)|['"]fs-extra['"]/;

const fsMatcher: SinkMatcher = (call: Node, scope: TaintScope, code: string) => {
  if (call.type !== "CallExpression") return undefined;
  const local = calleeName(call);
  if (!local || !FS_IMPORT.test(code)) return undefined;
  const isMember = call.callee.type === "MemberExpression" || call.callee.type === "OptionalMemberExpression";
  // For a bare call, use the name it was imported under (readFile as rf).
  const name = isMember ? local : importedNames(code, FS_MODULE, "fs").get(local);
  if (!name || (!FS_READ.has(name) && !FS_WRITE.has(name) && !FS_MKDIR.has(name))) return undefined;
  if (isMember && !FS_OBJ.test(memberPath(call.callee.object) ?? "")) return undefined;
  const args: Node[] = call.arguments ?? [];
  const pathArgs = ["rename", "renameSync", "copyFile", "copyFileSync", "symlink", "symlinkSync", "move", "moveSync", "copy", "copySync", "cp", "cpSync"].includes(name) ? args.slice(0, 2) : args.slice(0, 1);
  if (!pathArgs.some((a) => scope.isTainted(a))) return undefined;
  const direct = pathArgs.some((a) => a?.type === "Identifier" || isInterpolated(a, scope));
  return { sink: `${FS_WRITE.has(name) ? "write" : FS_MKDIR.has(name) ? "mkdir" : "read"}:${name}(...)`, direct };
};

// ----------------------------------------------------------------- ssrf
const HTTP_OBJ = /(^|\.)(axios|got|ky|https?|undici|superagent|needle)$/;
const HTTP_METHODS = new Set(["get", "post", "put", "patch", "delete", "head", "request", "options", "fetch", "stream"]);
const HTTP_BARE = new Set(["fetch", "axios", "got", "ky", "request", "nodeFetch", "undiciFetch"]);

/** Is the scheme+host of this URL fixed by the code? Then tool input only
 *  changes the path or query, which isn't SSRF. True for a literal
 *  "https://host/..." prefix, and for a URL that starts with a value that
 *  isn't tool input (`${BASE_URL}${endpoint}`, BASE + path). Looks through
 *  a variable to the expression it was built from. */
function hostIsFixed(expr: Node | undefined, scope: TaintScope, depth = 0): boolean {
  if (!expr || depth > 3) return false;
  const fixedPrefix = (s: string) => /^https?:\/\/[^/${}\s]+(\/|$)/i.test(s) && /^https?:\/\/[^/${}\s]+\//i.test(s + "/");
  if (expr.type === "Identifier" && scope.defs.has(expr.name)) return hostIsFixed(scope.defs.get(expr.name), scope, depth + 1);
  if (expr.type === "TemplateLiteral") {
    const head = expr.quasis?.[0]?.value?.cooked ?? "";
    if (/^https?:\/\/[^/${}\s]+\//i.test(head)) return true;
    // `${BASE}/x/${input}`: starts with a value from code, not input.
    if (head === "" && expr.expressions?.length > 0 && !scope.isTainted(expr.expressions[0])) return true;
    return false;
  }
  if (expr.type === "BinaryExpression" && expr.operator === "+") {
    let left = expr;
    while (left.type === "BinaryExpression" && left.operator === "+") left = left.left;
    if (left.type === "StringLiteral") return /^https?:\/\/[^/${}\s]+\//i.test(left.value);
    return !scope.isTainted(left);
  }
  // new URL(path, BASE): BASE fixes the host only if path can't be absolute;
  // treat as fixed when the base isn't input (a full URL in path is rare).
  if (expr.type === "NewExpression" && expr.callee?.name === "URL" && expr.arguments?.length === 2) return !scope.isTainted(expr.arguments[1]);
  void fixedPrefix;
  return false;
}

const ssrfMatcher: SinkMatcher = (call: Node, scope: TaintScope, code: string) => {
  if (call.type !== "CallExpression") return undefined;
  const name = calleeName(call);
  if (!name) return undefined;
  const isMember = call.callee.type === "MemberExpression" || call.callee.type === "OptionalMemberExpression";
  if (isMember) {
    if (!HTTP_METHODS.has(name) || !HTTP_OBJ.test(memberPath(call.callee.object) ?? "")) return undefined;
  } else {
    if (!HTTP_BARE.has(name)) return undefined;
    // request() is only undici's when imported from it.
    if (name === "request" && !/['"]undici['"]/.test(code)) return undefined;
  }
  const args: Node[] = call.arguments ?? [];
  let urlArg = args[0];
  if (urlArg?.type === "ObjectExpression") {
    urlArg = (urlArg.properties ?? []).find((p: Node) => p.key?.name === "url" || p.key?.name === "baseURL" || p.key?.name === "hostname" || p.key?.name === "host")?.value;
  }
  if (!urlArg || !scope.isTainted(urlArg) || hostIsFixed(urlArg, scope)) return undefined;
  return { sink: `${isMember ? memberPath(call.callee) : name}(...)`, direct: urlArg.type === "Identifier" || urlArg.type === "MemberExpression" || isInterpolated(urlArg, scope) };
};

// ------------------------------------------------------------ reporting
interface Kind {
  id: string;
  matcher: SinkMatcher;
  title: (h: SinkHit) => string;
  why: string;
  fix: string;
  /** Fix advice for Python findings, when it differs. */
  fixPy?: string;
  /** Fix advice for Go findings, when it differs. */
  fixGo?: string;
  /** Severity for an unvalidated direct / indirect hit. */
  severe: (h: SinkHit) => Severity;
}

const KINDS: Kind[] = [
  {
    id: "command-injection",
    matcher: commandMatcher,
    title: (h) =>
      /program from tool input/.test(h.sink)
        ? `Tool "${h.tool}" lets its input choose which program runs (${h.sink.replace(/\(.*$/, "")})`
        : `Tool "${h.tool}" runs code or shell commands built from its input (${h.sink})`,
    why: "Tool input is written by the AI, and the AI can be steered by anything it reads (a web page, an issue, a file). Input that reaches a shell or eval lets that text run commands on the machine hosting this server.",
    fix: "Avoid the shell: use execFile/spawn with a fixed program and an array of arguments, check input against a strict allowlist, and never pass it to eval/new Function.",
    fixPy: "Avoid the shell: call subprocess.run([...], shell=False) with a fixed program and a list of arguments (use shlex.quote only if a shell is unavoidable), check input against a strict allowlist, and never pass it to eval/exec.",
    fixGo: "Avoid the shell: call exec.Command with a fixed program and separate arguments (never \"sh\", \"-c\" with input), and check input against a strict allowlist.",
    severe: (h) => (/program from tool input/.test(h.sink) ? "high" : h.path === "direct" ? "critical" : "high"),
  },
  {
    id: "path-traversal",
    matcher: fsMatcher,
    title: (h) =>
      h.sink.startsWith("write:")
        ? `Tool "${h.tool}" writes or deletes files at a path from its input (${h.sink.slice(6)})`
        : h.sink.startsWith("mkdir:")
          ? `Tool "${h.tool}" creates folders at a path from its input (${h.sink.slice(6)})`
          : `Tool "${h.tool}" reads files at a path from its input (${h.sink.slice(5)})`,
    why: "No check keeps the path inside an allowed folder, so input like ../../.ssh/id_rsa or an absolute path reaches any file this server can open. Tool input is written by the AI, which can be steered by text it reads.",
    fix: "Resolve the path (path.resolve + fs.realpath to follow symlinks), then reject it unless it is inside an allowed root (path.relative(root, p) must not start with '..' and must not be absolute).",
    fixPy: "Resolve the path (Path(p).resolve(), which follows symlinks), then reject it unless it is inside an allowed root (resolved.is_relative_to(root)). Note that root / p with an absolute p ignores root entirely.",
    fixGo: "Clean and resolve the path (filepath.Abs, filepath.EvalSymlinks), then reject it unless it is inside an allowed root (filepath.Rel must not start with \"..\"), or use os.Root (Go 1.24+) to confine file access.",
    severe: (h) => (h.sink.startsWith("write:") ? "critical" : h.sink.startsWith("mkdir:") ? "medium" : "high"),
  },
  {
    id: "ssrf",
    matcher: ssrfMatcher,
    title: (h) => `Tool "${h.tool}" fetches a URL whose host comes from its input (${h.sink})`,
    why: "Input can point the request at http://169.254.169.254/ (cloud servers hand out credentials there), http://localhost:... or other internal services that trust requests from this machine, and the response may flow back to the AI.",
    fix: "Parse with new URL(), allow only https and an explicit list of hostnames, and after DNS lookup reject private, loopback and link-local addresses (or use a filtering agent such as request-filtering-agent). Don't follow redirects to other hosts.",
    fixPy: "Parse with urllib.parse.urlparse(), allow only https and an explicit list of hostnames, and after DNS lookup reject private, loopback and link-local addresses (ipaddress.ip_address(...).is_private). Don't follow redirects to other hosts (follow_redirects=False / allow_redirects=False).",
    fixGo: "Parse with url.Parse, allow only https and an explicit list of hostnames, and reject private, loopback and link-local addresses after DNS lookup (a custom net.Dialer Control func can enforce this). Set CheckRedirect to refuse other hosts.",
    severe: () => "high",
  },
];

function lower(s: Severity): Severity {
  return s === "critical" ? "medium" : s === "high" ? "medium" : "low";
}

export function findingsForHits(kind: Kind, rel: string, hits: SinkHit[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const h of hits) {
    const hash = createHash("sha1").update(`${h.tool}:${h.text}`).digest("hex").slice(0, 10);
    const where = h.file ?? rel;
    const id = `toolflow.${kind.id}.${where}.${h.tool}.${hash}`;
    const lineKey = `${kind.id}|${h.tool}|${where}|${h.line}`;
    if (seen.has(id) || seen.has(lineKey)) continue;
    seen.add(id);
    seen.add(lineKey);
    const severity = h.validated ? lower(kind.severe(h)) : kind.severe(h);
    const confidence = h.validated ? "low" : h.path === "direct" ? "high" : "medium";
    out.push({
      id,
      severity,
      confidence,
      title: kind.title(h),
      detail: `${kind.why} ${h.path === "direct" ? "The input is written straight into the call" : `The input reaches it ${h.via ? `through the helper ${h.via}()` : "through a variable"}`}. ${
        h.validated ? "Some check on the input was found first, so severity is lowered: make sure it really is a strict allowlist. " : ""
      }Fix: ${where.endsWith(".py") ? kind.fixPy ?? kind.fix : where.endsWith(".go") ? kind.fixGo ?? kind.fix : kind.fix}`,
      location: { file: where, line: h.line },
    });
  }
  return out;
}

/**
 * Follows MCP tool input to dangerous calls: JS/TS fully parsed, Python
 * (@mcp.tool functions) read line by line. Low-level Python servers are not
 * followed yet; that's reported so it never reads as a clean result.
 */
export async function checkToolFlows(repoPath: string): Promise<Finding[]> {
  const walk = await walkRepo(repoPath, (n) => SOURCE_EXT.has(path.extname(n)) || n.endsWith(".py") || n.endsWith(".go"));
  const findings: Finding[] = [];
  let analysed = 0;
  let toolFiles = 0;
  let pythonToolFiles = 0;
  let pythonUnfollowed = 0;
  const pythonHandwritten: string[] = [];
  let goToolFiles = 0;
  /** Python/Go files whose analysis failed (reported, never a silent pass). */
  const notAnalysed: string[] = [];

  // Toxic flows are judged per server: the nearest folder with a
  // package.json (a monorepo of separate servers isn't one server).
  const flowTools = new Map<string, FlowTool[]>();
  const proven = new Map<string, Set<Leg>>();
  const rootCache = new Map<string, string>();
  const serverOf = (rel: string): string => {
    let dir = path.posix.dirname(rel);
    const start = dir;
    if (rootCache.has(start)) return rootCache.get(start)!;
    while (dir !== "." && dir !== "/" && !existsSync(path.join(repoPath, dir, "package.json"))) dir = path.posix.dirname(dir);
    rootCache.set(start, dir);
    return dir;
  };

  // Parse lazily and cache, so imported helper files are read once.
  const annotated: AnnotatedTool[] = [];
  const cache = new Map<string, FileCtx | null>();
  const ctxFor = (abs: string): FileCtx | undefined => {
    if (cache.has(abs)) return cache.get(abs) ?? undefined;
    let ctx: FileCtx | undefined;
    try {
      const code = readFileSync(abs, "utf-8");
      const ast = parseSource(code, abs);
      if (ast) ctx = buildFileCtx(toRelPosix(repoPath, abs), code, ast);
    } catch {
      /* unreadable */
    }
    cache.set(abs, ctx ?? null);
    return ctx;
  };
  const load = (fromRel: string, spec: string): FileCtx | undefined => {
    const base = path.resolve(repoPath, path.dirname(fromRel), spec);
    const stem = base.replace(/\.(m|c)?js$/, "");
    for (const c of [base, ...[...SOURCE_EXT].map((e) => stem + e), ...[...SOURCE_EXT].map((e) => path.join(base, "index" + e))]) {
      if (existsSync(c) && statSync(c).isFile()) return ctxFor(c);
    }
    return undefined;
  };

  for (const file of walk.files) {
    const rel = toRelPosix(repoPath, file);
    if (TEST_PATH.test(rel) || DEV_ONLY.test(rel)) continue;
    let code: string;
    try {
      code = await readFile(file, "utf-8");
    } catch {
      continue;
    }
    if (file.endsWith(".go")) {
      if (/_test\.go$/.test(file) || !/\bCallToolRequest\b/.test(code)) continue;
      // The line-based readers must never take the whole scan down.
      let res: ReturnType<typeof findGoSinks>;
      let meta: ReturnType<typeof goToolMeta>;
      try {
        res = findGoSinks(code);
        meta = goToolMeta(code);
      } catch {
        notAnalysed.push(rel);
        continue;
      }
      const { hits, handlers } = res;
      if (handlers === 0) continue;
      goToolFiles++;
      const server = serverOf(rel);
      for (const t of meta) {
        if (t.description) findings.push(...descriptionFindings(t.name, t.description, { file: rel, line: t.line }));
        const list = flowTools.get(server) ?? [];
        list.push({ name: t.name, description: t.description, location: { file: rel, line: t.line } });
        flowTools.set(server, list);
      }
      for (const kind of KINDS) {
        const kh = hits.filter((h) => h.kind === kind.id).map((h) => h.hit);
        findings.push(...findingsForHits(kind, rel, kh));
        for (const h of kh) {
          const legs = proven.get(`${server}\u0000${h.tool}`) ?? new Set<Leg>();
          if (kind.id === "path-traversal" && h.sink.startsWith("read:")) legs.add("private");
          if (kind.id === "ssrf") (legs.add("untrusted"), legs.add("outbound"));
          proven.set(`${server}\u0000${h.tool}`, legs);
        }
      }
      continue;
    }
    if (file.endsWith(".py")) {
      let defs: ReturnType<typeof parsePythonDefs>;
      try {
        defs = parsePythonDefs(code);
      } catch {
        notAnalysed.push(rel);
        continue;
      }
      const tools = defs.filter((d): d is PyTool => d.tool !== undefined);
      if (tools.length === 0) {
        // Low-level Python servers aren't followed yet: @server.call_tool()
        // in SDK 1.x, Server(..., on_call_tool=fn) in 2.x.
        if (/@\w+\.call_tool\b|\bon_call_tool\s*=/.test(code)) pythonUnfollowed++;
        else if (isHandwrittenPythonServer(code)) pythonHandwritten.push(rel);
        continue;
      }
      pythonToolFiles++;
      const server = serverOf(rel);
      for (const t of tools) {
        if (t.description) findings.push(...descriptionFindings(t.tool, t.description, { file: rel, line: t.line }));
        let flows: ReturnType<typeof findPythonSinks>;
        try {
          flows = findPythonSinks(t, defs, code);
        } catch {
          if (!notAnalysed.includes(rel)) notAnalysed.push(rel);
          continue;
        }
        const legs = new Set<Leg>();
        for (const kind of KINDS) {
          const hits = flows.filter((f) => f.kind === kind.id).map((f) => f.hit);
          findings.push(...findingsForHits(kind, rel, hits));
          for (const h of hits) {
            if (kind.id === "path-traversal" && h.sink.startsWith("read:")) legs.add("private");
            if (kind.id === "ssrf") (legs.add("untrusted"), legs.add("outbound"));
          }
        }
        const list = flowTools.get(server) ?? [];
        list.push({ name: t.tool, description: t.description, location: { file: rel, line: t.line }, provenLegs: legs.size ? [...legs] : undefined });
        flowTools.set(server, list);
      }
      continue;
    }
    if (!HAS_TOOLS.test(code)) continue;
    toolFiles++;
    const ctx = ctxFor(path.resolve(file));
    if (!ctx) continue;
    analysed++;
    const server = serverOf(rel);
    for (const kind of KINDS) {
      const hits = findSinks(ctx, kind.matcher, load, kind.id);
      findings.push(...findingsForHits(kind, rel, hits));
      // What the code proves a tool can do, for the toxic-flow check.
      for (const h of hits) {
        const legs = proven.get(`${server}\u0000${h.tool}`) ?? new Set<Leg>();
        if (kind.id === "path-traversal" && h.sink.startsWith("read:")) legs.add("private");
        if (kind.id === "ssrf") (legs.add("untrusted"), legs.add("outbound"));
        proven.set(`${server}\u0000${h.tool}`, legs);
      }
    }
    const effects = toolCodeEffects(ctx.ast);
    for (const m of findToolMeta(ctx.ast)) {
      annotated.push({ name: m.name, description: m.description, annotations: m.annotations, location: { file: rel, line: m.line }, codeEffect: effects.get(m.name) });
      if (m.description) findings.push(...descriptionFindings(m.name, m.description, { file: rel, line: m.line }));
      const list = flowTools.get(server) ?? [];
      list.push({ name: m.name, description: m.description, location: { file: rel, line: m.line } });
      flowTools.set(server, list);
    }
  }
  // Tools found only through sink hits (no registerTool metadata) still count.
  for (const [key, legs] of proven) {
    const [server, name] = key.split("\u0000");
    const list = flowTools.get(server) ?? [];
    const t = list.find((x) => x.name === name);
    if (t) t.provenLegs = [...legs];
    else list.push({ name, provenLegs: [...legs] });
    flowTools.set(server, list);
  }

  // A toolkit whose tools all open files by design (a reverse-engineering
  // kit, a file manager) can produce dozens of near-identical findings.
  // Above GROUP_AT per kind+severity, show one finding listing the tools.
  const GROUP_AT = 5;
  const groups = new Map<string, Finding[]>();
  for (const f of findings) {
    const kindId = f.id.split(".")[1];
    const k = `${kindId}|${f.severity}|${f.confidence ?? ""}|${f.title.replace(/^Tool "[^"]+" /, "").replace(/\(.*\)$/, "")}`;
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k)!.push(f);
  }
  const grouped: Finding[] = [];
  for (const [k, list] of groups) {
    if (list.length <= GROUP_AT) {
      grouped.push(...list);
      continue;
    }
    const [kindId, severity, confidence] = k.split("|");
    const tools = [...new Set(list.map((f) => f.title.match(/^Tool "([^"]+)"/)?.[1] ?? "?"))];
    // Drop the trailing "(readFile(...))" sink note (it has nested brackets).
    const what = list[0].title.replace(/^Tool "[^"]+" /, "").replace(/\s*\((?:[^()]|\([^()]*\))*\)$/, "");
    grouped.push({
      id: `toolflow.${kindId}.group.${severity}.${confidence}.${createHash("sha1").update(list.map((f) => f.id).sort().join("|")).digest("hex").slice(0, 10)}`,
      severity: severity as Severity,
      confidence: (confidence || undefined) as Finding["confidence"],
      title:
        tools.length === 1
          ? `Tool "${tools[0]}" ${what} (${list.length} places)`
          : `${tools.length} tools ${what
              .replace(/^writes or deletes/, "write or delete")
              .replace(/^lets its/, "let their")
              .replace(/^(\w+)s\b/, "$1")
              .replace(/\bits input\b/, "their input")} (${list.length} places)`,
      detail: `Tools: ${tools.slice(0, 12).join(", ")}${tools.length > 12 ? ", ..." : ""}. First places: ${list
        .slice(0, 6)
        .map((f) => `${f.location?.file}:${f.location?.line}`)
        .join(", ")}. ${list[0].detail.replace(/ The input (is written|reaches)[^.]*\./, "")}`,
      location: list[0].location,
    });
  }
  findings.length = 0;
  findings.push(...grouped);

  findings.push(...checkToolAnnotations(annotated));
  findings.push(...checkToxicFlows(flowTools));

  if (notAnalysed.length > 0) {
    findings.push({
      id: "toolflow.analysis-failed",
      severity: "low",
      title: `${notAnalysed.length} Python/Go tool file(s) couldn't be analysed`,
      detail: `The line-based reader hit something it couldn't handle in: ${notAnalysed.slice(0, 8).join(", ")}${notAnalysed.length > 8 ? ", ..." : ""}. Those files were not checked for command injection, path traversal or SSRF, so this is not a clean result for them. Please report it.`,
    });
  }
  if (pythonUnfollowed > 0) {
    findings.push({
      id: "toolflow.python-not-analysed",
      severity: "low",
      title: `${pythonUnfollowed} low-level Python MCP file(s) (@server.call_tool or on_call_tool=) were NOT analysed for injection`,
      detail: "Python tools written with @mcp.tool() are followed; the low-level dispatcher style (@server.call_tool in SDK 1.x, on_call_tool= in 2.x) isn't yet. Its handlers were not checked for command injection, path traversal or SSRF, so this is not a clean result for them.",
    });
  }
  if (pythonHandwritten.length > 0) {
    findings.push({
      id: "toolflow.python-not-analysed.handwritten",
      severity: "low",
      title: `${pythonHandwritten.length} hand-written Python MCP server file(s) (no SDK) were NOT analysed for injection`,
      detail: `These answer tools/list and tools/call themselves: ${pythonHandwritten.slice(0, 8).join(", ")}${pythonHandwritten.length > 8 ? ", ..." : ""}. Their tool handlers were not checked for command injection, path traversal or SSRF, so this is not a clean result for them.`,
      location: { file: pythonHandwritten[0] },
    });
  }
  findings.push({
    id: "toolflow.summary",
    severity: "info",
    title: `Followed tool input in ${analysed} of ${toolFiles} JS/TS file(s), ${pythonToolFiles} Python and ${goToolFiles} Go file(s) that define MCP tools`,
    detail: `${findings.filter((f) => f.id.startsWith("toolflow.") && f.severity !== "info" && !f.id.startsWith("toolflow.python-not-analysed")).length} risky flow(s) found.${pythonToolFiles > 0 ? " Python is read line by line rather than fully parsed, so it can miss input passed in unusual ways." : ""}`,
  });
  return findings;
}

export { KINDS as TOOL_FLOW_KINDS };
