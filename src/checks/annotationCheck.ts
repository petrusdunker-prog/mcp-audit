import type { Finding } from "../types.js";

export interface AnnotatedTool {
  name: string;
  description?: string;
  annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean; [k: string]: unknown };
  /** Where it's defined (source scan only). */
  location?: { file: string; line?: number };
  /** What its code was seen doing (source scan only), e.g. calling rm(). */
  codeEffect?: { effect: "destructive" | "mutating"; call: string };
}

const DESTRUCTIVE_WORD = /^(delete|deletes|remove|removes|drop|drops|destroy|wipe|purge|erase|kill|terminate|truncate|overwrite|reset|revoke|uninstall|rm|unlink|clear|flush)$/i;
const MUTATING_WORD = /^(write|writes|update|updates|create|creates|edit|set|put|post|send|insert|upload|move|rename|modify|patch|append|install|deploy|execute|exec|run|push|merge|commit|publish)$/i;
// The description's opening verb ("Deletes the file ..."), so "does not
// delete anything" later in a sentence can't trigger it.
const DESTRUCTIVE_LEAD = /^\s*(permanently\s+|irreversibly\s+)?(delete|remove|drop|destroy|wipe|purge|erase|kill|terminate|truncate|overwrite|reset|revoke|uninstall|clear|flush)(s|es)?\b/i;
// No "send" here: "Sends a notification" is normal for read-only tools.
const MUTATING_LEAD = /^\s*(write|update|create|edit|insert|upload|move|rename|modify|patch|append|install|deploy|execute|run|push|merge|commit|publish)(s|es)?\b/i;

const words = (name: string) => name.split(/[_\-.\s]+|(?<=[a-z])(?=[A-Z])/).filter(Boolean);

function classify(t: AnnotatedTool): "destructive" | "mutating" | "neither" {
  const w = words(t.name);
  const desc = t.description ?? "";
  if (w.some((x) => DESTRUCTIVE_WORD.test(x)) || DESTRUCTIVE_LEAD.test(desc) || t.codeEffect?.effect === "destructive") return "destructive";
  // For changes, only the leading verb counts: update_issue, create_user.
  // get_post (a blog post) or trigger-resource-update (a notification about
  // an update) are not writes.
  if ((w[0] && MUTATING_WORD.test(w[0])) || MUTATING_LEAD.test(desc) || t.codeEffect?.effect === "mutating") return "mutating";
  return "neither";
}

/** "its name/description says it" or "its code calls rm(...)". */
function why(t: AnnotatedTool, kind: "destructive" | "mutating"): string {
  const byName = (() => {
    const w = words(t.name);
    const desc = t.description ?? "";
    return kind === "destructive" ? w.some((x) => DESTRUCTIVE_WORD.test(x)) || DESTRUCTIVE_LEAD.test(desc) : (w[0] && MUTATING_WORD.test(w[0])) || MUTATING_LEAD.test(desc);
  })();
  return byName || !t.codeEffect ? "its name/description says it" : `its code calls ${t.codeEffect.call}, so it`;
}


/**
 * Do a tool's annotations match what it does? Clients rely on them: some
 * auto-approve readOnlyHint tools or skip the confirmation for tools not
 * marked destructive. Judged from the tool name, the description's opening
 * verb, and (source scans) what the code calls.
 *
 * A tool with NO destructiveHint is not flagged: the MCP spec defaults it to
 * true (destructive) unless readOnlyHint is set, so clients already warn.
 */
export function checkToolAnnotations(tools: AnnotatedTool[]): Finding[] {
  const findings: Finding[] = [];

  for (const t of tools) {
    const kind = classify(t);
    if (kind === "neither") continue;
    const a = t.annotations ?? {};
    if (a.readOnlyHint === true) {
      findings.push({
        id: `annotation.readonly-but-${kind}.${t.name}`,
        severity: "high",
        confidence: kind === "destructive" ? "high" : "medium",
        title: `Tool "${t.name}" is labelled read-only but ${kind === "destructive" ? "deletes or destroys" : "changes"} things`,
        detail: `It declares readOnlyHint: true, yet ${why(t, kind)} ${kind === "destructive" ? "removes or destroys data" : "writes, sends or changes something"}. Clients may auto-approve read-only tools without asking the user, so a wrong label can let it run unchecked. Set readOnlyHint: false${kind === "destructive" ? " and destructiveHint: true" : ""}.`,
        location: t.location,
      });
      continue;
    }
    if (kind === "destructive" && a.destructiveHint === false) {
      findings.push({
        id: `annotation.destructive-marked-safe.${t.name}`,
        severity: "medium",
        confidence: "high",
        title: `Tool "${t.name}" deletes or destroys things but declares destructiveHint: false`,
        detail: "Clients use destructiveHint to decide whether to warn before running a tool. Saying false for a deleting tool removes that warning. Set destructiveHint: true.",
        location: t.location,
      });
      continue;
    }
  }

  return findings;
}
