import type { Finding } from "../types.js";

/**
 * Toxic flows ("lethal trifecta"): one server whose tools, together, can
 *   U  read content a stranger controls (web pages, issues, email, ...),
 *   P  reach private data (files, databases, private repos, ...), and
 *   X  send data somewhere others can see (messages, comments, any URL).
 * Text planted in U can then tell the model to collect P and leak it via X,
 * with every single call looking reasonable. No individual tool is buggy;
 * the combination is the risk.
 */

export type Leg = "untrusted" | "private" | "outbound";

export interface FlowTool {
  name: string;
  description?: string;
  /** Live mode: the input schema (a free-form URL parameter matters). */
  inputSchema?: unknown;
  /** Source mode: legs proven by the code itself (sinks reached). */
  provenLegs?: Leg[];
  location?: { file: string; line?: number };
}

const READ_VERBS = new Set(["get", "read", "list", "search", "find", "fetch", "view", "show", "query", "load", "cat", "open", "browse", "retrieve", "lookup", "download", "scrape", "crawl", "extract", "summarize", "summarise", "watch", "monitor", "check", "inspect", "describe", "run", "execute"]);
const SEND_VERBS = new Set(["send", "post", "publish", "share", "upload", "create", "add", "reply", "forward", "notify", "comment", "push", "submit", "tweet", "message", "email", "invite", "broadcast", "dispatch", "open"]);
const UNTRUSTED_OBJ = new Set(["url", "web", "webpage", "page", "website", "site", "html", "internet", "issue", "pr", "pull", "comment", "email", "mail", "inbox", "message", "tweet", "rss", "feed", "reddit", "youtube", "transcript", "discussion", "review", "ticket", "thread", "post", "article", "news", "browser", "chat", "conversation", "channel", "dm"]);
const PRIVATE_OBJ = new Set(["file", "dir", "directory", "folder", "path", "database", "db", "sql", "table", "record", "secret", "credential", "password", "vault", "env", "calendar", "event", "contact", "drive", "document", "doc", "note", "memory", "repo", "repository", "customer", "row", "collection", "bucket", "code", "commit", "branch", "log", "keychain", "spreadsheet", "sheet", "invoice", "payment", "user", "profile", "account", "query", "schema"]);
const OUTBOUND_OBJ = new Set(["email", "mail", "message", "slack", "channel", "webhook", "comment", "issue", "pr", "pull", "gist", "tweet", "post", "request", "http", "url", "reply", "dm", "chat", "sms", "review"]); // not "notification": that goes to the client itself
// Names that are a web-read on their own.
const WEB_READERS = /^(fetch|scrape|crawl|browse|navigate|browser_navigate|web_search|search_web|http_get|get_url|read_url|fetch_url|fetch_page|get_webpage)$/;

const tokens = (s: string) =>
  s
    .split(/[^A-Za-z0-9]+|(?<=[a-z])(?=[A-Z])/)
    .filter(Boolean)
    .map((w) => singular(w.toLowerCase()));

function singular(w: string): string {
  if (w.length <= 3) return w;
  if (w.endsWith("ies")) return w.slice(0, -3) + "y";
  if (/(ss|x|ch|sh)es$/.test(w)) return w.slice(0, -2);
  if (w.endsWith("s") && !w.endsWith("ss")) return w.slice(0, -1);
  return w;
}

const firstSentence = (d?: string) => (d ?? "").split(/(?<=[.!?])\s|\n/)[0].slice(0, 160);

function hasUrlParam(schema: unknown): boolean {
  const props = (schema as { properties?: Record<string, { type?: string }> } | undefined)?.properties;
  if (!props) return false;
  return Object.keys(props).some((k) => /^(url|uri|link|href|endpoint|target_url|webhook(_url)?)$/i.test(k));
}

/** Which legs a single tool provides. */
export function classifyTool(t: FlowTool): Set<Leg> {
  const legs = new Set<Leg>(t.provenLegs ?? []);
  // Verb and object must come from the same source (the name, or the
  // description's first sentence), so a verb in one can't pair with an
  // unrelated noun in the other.
  for (const words of [tokens(t.name), tokens(firstSentence(t.description))]) {
    if (words.length === 0) continue;
    const verb = words.find((w) => READ_VERBS.has(w) || SEND_VERBS.has(w));
    if (!verb) continue;
    const objs = words.filter((w) => w !== verb);
    // The name decides when it has a verb; the description is a fallback
    // for names without one ("gmail", "jira").
    if (READ_VERBS.has(verb)) {
      if (objs.some((w) => UNTRUSTED_OBJ.has(w))) legs.add("untrusted");
      if (objs.some((w) => PRIVATE_OBJ.has(w))) legs.add("private");
    }
    if (SEND_VERBS.has(verb) && objs.some((w) => OUTBOUND_OBJ.has(w))) legs.add("outbound");
    break;
  }
  if (WEB_READERS.test(t.name.toLowerCase())) legs.add("untrusted");
  // Fetching an arbitrary URL is also a way out: data can ride in the URL.
  if (hasUrlParam(t.inputSchema) && (legs.has("untrusted") || /fetch|http|request|url|browse|navigate|scrape|crawl/i.test(t.name))) {
    legs.add("untrusted");
    legs.add("outbound");
  }
  return legs;
}

const LEG_LABEL: Record<Leg, string> = {
  untrusted: "read content others control",
  private: "reach private data",
  outbound: "send data out",
};

/**
 * One finding per server whose tools cover all three legs. `servers` maps a
 * server label (a package folder, or the live target) to its tools.
 */
export function checkToxicFlows(servers: Map<string, FlowTool[]>): Finding[] {
  const findings: Finding[] = [];
  for (const [server, tools] of servers) {
    const by: Record<Leg, string[]> = { untrusted: [], private: [], outbound: [] };
    for (const t of tools) for (const leg of classifyTool(t)) by[leg].push(t.name);
    if (by.untrusted.length && by.private.length && by.outbound.length) {
      const list = (leg: Leg) => `${LEG_LABEL[leg]}: ${by[leg].slice(0, 6).join(", ")}${by[leg].length > 6 ? ", ..." : ""}`;
      const where = tools.find((t) => by.untrusted.includes(t.name))?.location;
      findings.push({
        id: server === "." ? "toxicflow.trifecta" : `toxicflow.trifecta.${server}`,
        severity: "medium",
        confidence: "medium",
        title: `Tools in ${server === "." ? "this server" : server} can be chained to leak private data (toxic flow)`,
        detail:
          `Together these tools can ${list("untrusted")}; ${list("private")}; ${list("outbound")}. ` +
          "Text planted in the first kind (a web page, an issue, an email) can tell the AI to read private data and send it out, and each call looks harmless on its own. " +
          "Reduce the combination: split risky tools into separate servers, restrict where outbound tools can send (allowlists), mark them destructiveHint/openWorldHint so clients ask before running them, and don't expose all three to the same agent by default.",
        location: where,
      });
    }
  }
  return findings;
}
