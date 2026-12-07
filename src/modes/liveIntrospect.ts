import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import {
  StreamableHTTPClientTransport,
  StreamableHTTPError,
} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { UnauthorizedError } from "@modelcontextprotocol/sdk/client/auth.js";
import type { AuditReport, Finding } from "../types.js";
import { VERSION } from "../version.js";
import { redactReport } from "../mask.js";
import { checkToolPermissions } from "../checks/permissionCheck.js";
import { checkToolAnnotations } from "../checks/annotationCheck.js";
import { checkToxicFlows } from "../checks/toxicFlowCheck.js";
import { checkPromptInjection, scanTextForInjection, collectText } from "../checks/injectionCheck.js";

/** More pages than any honest server needs; past it, say the list was cut. */
export const MAX_LIST_PAGES = 100;

/**
 * Follows nextCursor until the server stops sending one. A server can hide
 * a tool on page two from an auditor that reads only page one. Stops at
 * MAX_LIST_PAGES or a repeated cursor and reports that as `truncated`.
 */
export async function listAllPages<T>(
  fetchPage: (cursor?: string) => Promise<{ nextCursor?: string }>,
  key: string
): Promise<{ items: T[]; truncated: boolean; pages: number }> {
  const items: T[] = [];
  const seen = new Set<string>();
  let cursor: string | undefined;
  for (let pages = 1; pages <= MAX_LIST_PAGES; pages++) {
    const page = (await fetchPage(cursor)) as { nextCursor?: string } & Record<string, unknown>;
    const got = page[key];
    if (Array.isArray(got)) items.push(...(got as T[]));
    const next = page.nextCursor;
    if (typeof next !== "string" || next === "") return { items, truncated: false, pages };
    if (seen.has(next)) return { items, truncated: true, pages };
    seen.add(next);
    cursor = next;
  }
  return { items, truncated: true, pages: MAX_LIST_PAGES };
}

/** The finding for a list that had to be cut short. */
export function truncatedListFinding(what: string, prefix: string, count: number): Finding {
  return {
    id: `${prefix}.list-truncated.${what}`,
    severity: "medium",
    title: `Stopped reading the server's ${what} list after ${count} item(s): it never ended`,
    detail: `The server either repeated a page cursor or kept sending pages past ${MAX_LIST_PAGES}. Any ${what} after that point were NOT checked. An honest server ends its list; this one may be hiding entries.`,
  };
}

export interface LiveTarget {
  command?: string;
  args?: string[];
  url?: string;
  /** Also read resource contents (resources/read, read-only by protocol). */
  readResources?: boolean;
}

// Generous: a first `npx -y some-server` run downloads the package before
// it can answer, which easily takes more than 15s on a slow connection.
const DEFAULT_CONNECT_TIMEOUT_MS = 60_000;

function connectTimeoutMs(): number {
  const n = Number(process.env.MCP_AUDIT_LIVE_TIMEOUT_MS);
  return Number.isFinite(n) && n > 0 ? n : DEFAULT_CONNECT_TIMEOUT_MS;
}

class ConnectTimeoutError extends Error {}

export type ConnectFailure =
  | { kind: "auth"; status: number | "unauthorized" }
  | { kind: "http"; status: number }
  | { kind: "unreachable"; reason: string };

/**
 * Only a real 401/403 (or the SDK's own UnauthorizedError) is evidence that
 * authentication is enforced. A refused connection, DNS failure, TLS error,
 * timeout, 404 or 500 says nothing about auth. Reporting those as a "good
 * sign" was a false all-clear.
 */
export function classifyConnectError(err: unknown): ConnectFailure {
  if (err instanceof UnauthorizedError) return { kind: "auth", status: "unauthorized" };
  if (err instanceof StreamableHTTPError) {
    const code = err.code;
    if (code === 401 || code === 403) return { kind: "auth", status: code };
    if (typeof code === "number" && code > 0) return { kind: "http", status: code };
    return { kind: "unreachable", reason: err.message.slice(0, 200) };
  }
  if (err instanceof ConnectTimeoutError) return { kind: "unreachable", reason: err.message };
  const e = err as { message?: string; cause?: { code?: string; message?: string } };
  const cause = e?.cause?.code ?? e?.cause?.message;
  const msg = e?.message ?? String(err);
  return { kind: "unreachable", reason: (cause ? `${msg} (${cause})` : msg).slice(0, 200) };
}

export async function connectWithTimeout(
  client: Client,
  transport: Parameters<Client["connect"]>[0]
): Promise<void> {
  const ms = connectTimeoutMs();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new ConnectTimeoutError(`no MCP handshake within ${ms}ms`)), ms);
  });
  try {
    await Promise.race([client.connect(transport), timeout]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function failureFinding(target: LiveTarget, failure: ConnectFailure): Finding {
  if (target.url && failure.kind === "auth") {
    return {
      id: "live.http-auth-enforced",
      severity: "info",
      title: "Connection rejected without credentials",
      detail: `Good sign: the server answered ${
        failure.status === "unauthorized" ? "with an authorization challenge" : `HTTP ${failure.status}`
      } to a request that carried no credentials.`,
    };
  }
  if (target.url && failure.kind === "http") {
    return {
      id: "live.http-unexpected-status",
      severity: "medium",
      incomplete: true,
      title: `Auth check INCOMPLETE: server answered HTTP ${failure.status}`,
      detail: `HTTP ${failure.status} is not an authentication refusal, so this does NOT show that auth is enforced. Check that the URL points at the MCP endpoint (often /mcp) and re-run.`,
    };
  }
  const reason = failure.kind === "unreachable" ? failure.reason : `HTTP ${failure.status}`;
  return {
    id: "live.connect-failed",
    severity: "medium",
    incomplete: true,
    title: "Live audit INCOMPLETE: could not connect to target",
    detail: `Nothing was audited, so this is NOT a clean result. Reason: ${reason}`,
  };
}

const MAX_PROMPTS = 20;
const MAX_RESOURCES = 10;
const MAX_RESOURCE_CHARS = 200_000;

/**
 * Everything else the server hands the AI, scanned with the same injection
 * heuristics as tool metadata:
 *  - the server's `instructions` (many clients put these straight into the
 *    system prompt)
 *  - prompt templates: their metadata, and the messages of prompts that
 *    need no arguments (prompts/get is read-only by protocol)
 *  - resources: metadata always; contents only with readResources
 * Only protocol methods that read are used; nothing is called that could
 * change anything.
 */
async function auditReturnedText(client: Client, readResources: boolean): Promise<Finding[]> {
  const findings: Finding[] = [];
  const caps = client.getServerCapabilities() ?? {};
  const checked: string[] = [];

  const instructions = client.getInstructions?.();
  if (instructions) {
    checked.push("server instructions");
    findings.push(...scanTextForInjection(instructions, "Server instructions", "server-instructions"));
  }

  if (caps.prompts) {
    try {
      const list = await listAllPages<Awaited<ReturnType<Client["listPrompts"]>>["prompts"][number]>(
        (cursor) => client.listPrompts(cursor ? { cursor } : undefined),
        "prompts"
      );
      const prompts = list.items;
      if (list.truncated) findings.push(truncatedListFinding("prompts", "live", prompts.length));
      checked.push(`${prompts.length} prompt(s)`);
      // Metadata of every prompt; content (prompts/get) of the first few.
      for (const [i, p] of prompts.entries()) {
        findings.push(...scanTextForInjection(collectText(p), `Prompt "${p.name}" metadata`, `prompt.${p.name}`));
        if (i < MAX_PROMPTS && !(p.arguments ?? []).some((a) => a.required)) {
          try {
            const got = await client.getPrompt({ name: p.name, arguments: {} });
            findings.push(...scanTextForInjection(collectText(got.messages), `Prompt "${p.name}" content`, `prompt-content.${p.name}`));
          } catch {
            /* a prompt that needs input we don't have */
          }
        }
      }
    } catch (err) {
      findings.push({ id: "injection.prompts-unreadable", severity: "info", title: "Could not list prompts", detail: String(err).slice(0, 200) });
    }
  }

  if (caps.resources) {
    try {
      const list = await listAllPages<Awaited<ReturnType<Client["listResources"]>>["resources"][number]>(
        (cursor) => client.listResources(cursor ? { cursor } : undefined),
        "resources"
      );
      const resources = list.items;
      if (list.truncated) findings.push(truncatedListFinding("resources", "live", resources.length));
      checked.push(`${resources.length} resource(s)${readResources ? "" : " (metadata only)"}`);
      for (const r of resources.slice(0, readResources ? MAX_RESOURCES : resources.length)) {
        findings.push(...scanTextForInjection(collectText(r), `Resource "${r.name ?? r.uri}" metadata`, `resource.${r.uri}`));
        if (readResources) {
          try {
            const got = await client.readResource({ uri: r.uri });
            const text = collectText(got.contents.map((c) => ("text" in c ? c.text : ""))).slice(0, MAX_RESOURCE_CHARS);
            findings.push(...scanTextForInjection(text, `Resource "${r.name ?? r.uri}" content`, `resource-content.${r.uri}`));
          } catch {
            /* unreadable resource */
          }
        }
      }
    } catch (err) {
      findings.push({ id: "injection.resources-unreadable", severity: "info", title: "Could not list resources", detail: String(err).slice(0, 200) });
    }
  }

  findings.push({
    id: "injection.returned-text-summary",
    severity: "info",
    title: `Checked what the server returns for prompt injection: ${checked.length ? checked.join(", ") : "nothing besides tools"}`,
    detail: readResources || !caps.resources ? "Same heuristics as tool metadata." : "Resource contents were not read; add --read-resources to check them too (resources/read is read-only by protocol).",
  });
  return findings;
}

/**
 * Connect to an MCP server, either by launching it over stdio or by dialing
 * an HTTP(S) URL with no credentials, and introspect its declared tools. For
 * a URL target, a successful connection *is* the auth finding: a server that
 * hands back a tool list with zero credentials has no auth on this endpoint.
 */
export async function auditLive(target: LiveTarget): Promise<AuditReport> {
  if (!target.url && !target.command) {
    throw new Error("auditLive requires either a url or a command");
  }

  const transport = target.url
    ? new StreamableHTTPClientTransport(new URL(target.url))
    : new StdioClientTransport({ command: target.command!, args: target.args ?? [] });

  const client = new Client({ name: "mcp-audit", version: VERSION });
  const findings: Finding[] = [];

  try {
    await connectWithTimeout(client, transport);
    // Fetch tools before claiming "no auth": a server may accept the
    // handshake and only refuse on the first real request.
    const list = await listAllPages<Awaited<ReturnType<Client["listTools"]>>["tools"][number]>(
      (cursor) => client.listTools(cursor ? { cursor } : undefined),
      "tools"
    );
    const tools = list.items;
    if (list.truncated) findings.push(truncatedListFinding("tools", "live", tools.length));

    if (target.url) {
      findings.push({
        id: "live.http-no-auth",
        severity: "high",
        title: "Server accepted connection with no credentials",
        detail:
          "mcp-audit connected and listed tools from this URL without sending any Authorization header or API key. This only tells you no credential is required from wherever this check was run — if the URL is loopback-only, exposure is limited to local processes; if it's reachable over a network, this is an open door to anyone who finds the URL.",
      });
    }

    findings.push({
      id: "live.tools-discovered",
      severity: "info",
      title: `Discovered ${tools.length} tool(s)`,
      detail: tools.map((t) => t.name).join(", ") || "(none)",
    });

    for (const tool of tools) {
      findings.push({
        id: `live.tool.${tool.name}`,
        severity: "info",
        title: `Tool: ${tool.name}`,
        detail: tool.description?.slice(0, 200) ?? "(no description)",
      });
    }

    findings.push(...checkToolPermissions(tools));
    findings.push(...checkToolAnnotations(tools as { name: string; description?: string; annotations?: Record<string, boolean> }[]));
    findings.push(...checkPromptInjection(tools));
    findings.push(...checkToxicFlows(new Map([[".", tools.map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema }))]])));
    findings.push(...(await auditReturnedText(client, target.readResources === true)));
  } catch (err) {
    findings.push(failureFinding(target, classifyConnectError(err)));
  } finally {
    // Always close: after a timeout or a half-open handshake the transport
    // (and a spawned stdio child) may still be alive.
    await client.close().catch(() => {});
  }

  return redactReport({
    target: target.url ?? `${target.command} ${(target.args ?? []).join(" ")}`.trim(),
    mode: "live",
    findings,
  });
}
