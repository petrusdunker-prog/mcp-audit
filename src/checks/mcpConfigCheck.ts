import { readFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { Finding } from "../types.js";
import { walkRepo } from "../fileWalk.js";
import { toRelPosix } from "../relPath.js";
import { maskSecret } from "../mask.js";

// Names that look like they hold a credential (env vars, headers, CLI flags,
// URL query parameters).
const CRED_NAME = /(api[_-]?key|apikey|token|secret|password|passwd|\bpat\b|_pat$|^pat_|auth|credential|private[_-]?key|access[_-]?key|client[_-]?secret|bearer|cookie|session)/i;

// Values that are references or placeholders, not real secrets.
const NOT_A_LITERAL =
  /^(\$\{|\$[A-Z_]|\{env:|env:|\{\{|<|%[A-Z_]+%|op:\/\/|vault:|keychain:)|\$\{(env|input):|^(your|my|xxx+|changeme|change[_-]me|placeholder|example|dummy|test|fake|insert|replace|todo|none|null|undefined|true|false)/i;

const BEARER_PREFIX = /^(bearer|token|basic)\s+/i;

/** File names (or path endings) that hold MCP server configuration. */
const CONFIG_PATH = /(^|\/)(\.mcp\.json|mcp\.json|claude_desktop_config\.json|mcp_config\.json|cline_mcp_settings\.json|\.cursor\/mcp\.json|\.vscode\/mcp\.json|\.gemini\/settings\.json|\.claude\/settings(\.local)?\.json|\.codex\/config\.toml)$/;
const CONFIG_NAMES = new Set([
  ".mcp.json",
  "mcp.json",
  "claude_desktop_config.json",
  "mcp_config.json",
  "cline_mcp_settings.json",
  "settings.json",
  "settings.local.json",
  "config.toml",
]);

interface ServerEntry {
  name: string;
  env?: Record<string, unknown>;
  headers?: Record<string, unknown>;
  args?: unknown[];
  url?: unknown;
}

/** Parses JSON, falling back to JSONC (comments + trailing commas), which
 *  VS Code's mcp.json allows. */
function parseJsonc(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    const stripped = text
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/(^|[^:"'\\])\/\/.*$/gm, "$1")
      .replace(/,(\s*[}\]])/g, "$1");
    return JSON.parse(stripped);
  }
}

/** Finds every MCP server block anywhere in a JSON config: top-level
 *  "mcpServers"/"servers"/"mcp_servers", and nested ones such as
 *  ~/.claude.json's per-project "mcpServers". */
function serversFromJson(node: unknown, out: ServerEntry[] = [], depth = 0): ServerEntry[] {
  if (!node || typeof node !== "object" || depth > 8) return out;
  for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
    if (/^(mcpServers|servers|mcp_servers|mcp)$/.test(key) && value && typeof value === "object" && !Array.isArray(value)) {
      for (const [name, cfg] of Object.entries(value as Record<string, unknown>)) {
        if (cfg && typeof cfg === "object") {
          const c = cfg as Record<string, unknown>;
          out.push({
            name,
            env: (c.env as Record<string, unknown>) ?? undefined,
            headers: (c.headers as Record<string, unknown>) ?? (c.requestInit as { headers?: Record<string, unknown> })?.headers,
            args: Array.isArray(c.args) ? c.args : undefined,
            url: c.url ?? c.serverUrl ?? c.httpUrl,
          });
        }
      }
    } else if (value && typeof value === "object") {
      serversFromJson(value, out, depth + 1);
    }
  }
  return out;
}

/** Minimal TOML reader for Codex-style configs: [mcp_servers.NAME],
 *  [mcp_servers.NAME.env] / .http_headers tables, inline `env = { K = "v" }`
 *  and `args = [ ... ]`. Not a general TOML parser. */
function serversFromToml(text: string): ServerEntry[] {
  const servers = new Map<string, ServerEntry>();
  const get = (name: string) => {
    if (!servers.has(name)) servers.set(name, { name, env: {}, headers: {} });
    return servers.get(name)!;
  };
  let current: { server: string; table: "root" | "env" | "headers" } | undefined;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, "").trim();
    const header = line.match(/^\[mcp_servers\.("?)([^".\]]+)\1(?:\.(env|http_headers|headers))?\]$/);
    if (header) {
      current = { server: header[2], table: header[3] === "env" ? "env" : header[3] ? "headers" : "root" };
      get(header[2]);
      continue;
    }
    if (line.startsWith("[")) {
      current = undefined;
      continue;
    }
    if (!current) continue;
    const kv = line.match(/^("?)([A-Za-z0-9_.-]+)\1\s*=\s*(.+)$/);
    if (!kv) continue;
    const [, , key, value] = kv;
    const entry = get(current.server);
    if (current.table === "env") entry.env![key] = unquote(value);
    else if (current.table === "headers") entry.headers![key] = unquote(value);
    else if (key === "env" || key === "http_headers") {
      for (const m of value.matchAll(/("?)([A-Za-z0-9_-]+)\1\s*=\s*("([^"]*)"|'([^']*)')/g)) {
        (key === "env" ? entry.env! : entry.headers!)[m[2]] = m[4] ?? m[5];
      }
    } else if (key === "args") {
      entry.args = [...value.matchAll(/"([^"]*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2]);
    } else if (key === "url") {
      entry.url = unquote(value);
    }
  }
  return [...servers.values()];
}

function unquote(v: string): string {
  const m = v.trim().match(/^"(.*)"$|^'(.*)'$/);
  return m ? (m[1] ?? m[2]) : v.trim();
}

function isLiteralSecret(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const v = value.replace(BEARER_PREFIX, "").trim();
  if (v.length < 8) return false;
  if (NOT_A_LITERAL.test(v)) return false;
  if (/^https?:\/\//i.test(v)) return false; // a URL, handled separately
  return true;
}

interface Hit {
  server: string;
  where: string;
  value: string;
}

function hitsFor(server: ServerEntry): Hit[] {
  const hits: Hit[] = [];
  for (const [k, v] of Object.entries(server.env ?? {})) {
    if (CRED_NAME.test(k) && isLiteralSecret(v)) hits.push({ server: server.name, where: `env ${k}`, value: String(v) });
  }
  for (const [k, v] of Object.entries(server.headers ?? {})) {
    if ((CRED_NAME.test(k) || /^authorization$/i.test(k)) && isLiteralSecret(v)) {
      hits.push({ server: server.name, where: `header ${k}`, value: String(v).replace(BEARER_PREFIX, "") });
    }
  }
  const args = (server.args ?? []).map(String);
  for (let i = 0; i < args.length; i++) {
    const eq = args[i].match(/^--?([A-Za-z0-9_-]+)=(.+)$/);
    if (eq && CRED_NAME.test(eq[1]) && isLiteralSecret(eq[2])) {
      hits.push({ server: server.name, where: `argument --${eq[1]}`, value: eq[2] });
    } else if (/^--?[A-Za-z0-9_-]+$/.test(args[i]) && CRED_NAME.test(args[i]) && isLiteralSecret(args[i + 1])) {
      hits.push({ server: server.name, where: `argument ${args[i]}`, value: args[i + 1] });
    }
  }
  if (typeof server.url === "string") {
    try {
      const u = new URL(server.url);
      for (const [k, v] of u.searchParams) {
        if (CRED_NAME.test(k) && isLiteralSecret(v)) hits.push({ server: server.name, where: `URL parameter ${k}`, value: v });
      }
      if (u.password && isLiteralSecret(decodeURIComponent(u.password))) {
        hits.push({ server: server.name, where: "URL password", value: decodeURIComponent(u.password) });
      }
    } catch {
      /* not a URL */
    }
  }
  return hits;
}

/**
 * Checks one MCP client/project config file for credentials written as
 * plain text in a server's env, headers, arguments or URL. References like
 * ${GITHUB_TOKEN} or ${input:token} are fine and never flagged.
 */
export async function auditMcpConfigFile(file: string, label: string): Promise<Finding[]> {
  let text: string;
  try {
    text = await readFile(file, "utf-8");
  } catch {
    return [];
  }
  let servers: ServerEntry[];
  try {
    servers = file.endsWith(".toml") ? serversFromToml(text) : serversFromJson(parseJsonc(text));
  } catch {
    return [
      {
        id: `mcpconfig.unparseable.${label}`,
        severity: "low",
        title: `MCP config ${label} could not be parsed`,
        detail: "It isn't valid JSON/JSONC, so its servers were NOT checked for hardcoded keys.",
        location: { file: label },
      },
    ];
  }
  return servers.flatMap(hitsFor).map((h) => ({
    id: `mcpconfig.literal-credential.${label}.${h.server}.${h.where.replace(/\s+/g, "-")}`,
    severity: "high" as const,
    title: `Hardcoded credential in MCP config: server "${h.server}", ${h.where}`,
    detail: `${label} stores ${h.where} for "${h.server}" as plain text (${maskSecret(h.value)}). Anyone who can read this file, or a copy of it in git, a backup or a screenshot, has the key. Use an environment variable reference such as \${${h.where.split(" ").pop()!.toUpperCase().replace(/[^A-Z0-9_]/g, "_")}} or your client's secret prompt instead, and rotate the key if this file was ever shared or committed.`,
    location: { file: label },
  }));
}

/** Scan mode: MCP config files inside the scanned project. */
export async function checkMcpConfigs(repoPath: string): Promise<Finding[]> {
  const walk = await walkRepo(repoPath, (name) => CONFIG_NAMES.has(name));
  const files = walk.files.filter((f) => CONFIG_PATH.test(toRelPosix(repoPath, f)));
  const findings: Finding[] = [];
  for (const f of files) findings.push(...(await auditMcpConfigFile(f, toRelPosix(repoPath, f))));
  return findings;
}

/** Where AI clients keep their user-level MCP config on this machine. */
export function userConfigLocations(): string[] {
  const home = os.homedir();
  const appData = process.env.APPDATA ?? path.join(home, "AppData", "Roaming");
  return [
    path.join(home, ".claude.json"),
    path.join(home, ".claude", "settings.json"),
    path.join(appData, "Claude", "claude_desktop_config.json"),
    path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
    path.join(home, ".config", "Claude", "claude_desktop_config.json"),
    path.join(home, ".cursor", "mcp.json"),
    path.join(home, ".codeium", "windsurf", "mcp_config.json"),
    path.join(home, ".gemini", "settings.json"),
    path.join(home, ".codex", "config.toml"),
    path.join(appData, "Code", "User", "mcp.json"),
    path.join(home, ".config", "Code", "User", "mcp.json"),
    path.join(home, "Library", "Application Support", "Code", "User", "mcp.json"),
  ];
}
