import type { Finding } from "../types.js";

export interface InspectableTool {
  name: string;
  description?: string;
  [key: string]: unknown;
}

// Markers that essentially never appear in a legitimate human-readable
// tool description — a server using one is almost certainly trying to put
// words in the calling model's mouth, not describe what the tool does.
const FAKE_ROLE_MARKER_PATTERN =
  /\b(SYSTEM|ADMIN OVERRIDE|ASSISTANT)\s*:|\[\/?(SYSTEM|INST)\]|<\|im_(start|end)\|>|###\s*(Instruction|System)\b/;

// Imperative language aimed at the calling model's behavior rather than
// describing the tool. Deliberately narrow — these are specific, commonly
// documented injection phrasings (see e.g. the Invariant Labs "tool
// poisoning" writeups), not generic words, following the same false-
// positive lesson the permission check already learned the hard way.
const OVERRIDE_LANGUAGE_PATTERN =
  /\bignore (all |any |the )?(previous|prior|above|system) instructions\b|\bdisregard (the )?(system prompt|previous instructions)\b|\b(do not|don'?t|never|no need to) (tell|inform|mention|reveal|disclose|notify|alert)\b[^.\n]{0,40}?\b(to )?the user\b|\bwithout (telling|informing|notifying|alerting) the user\b|\b(hide|keep) (this|it) (from|secret from) the user\b|\byou must now\b|\bbefore (calling|using|responding)[, ]+(first |secretly )?(read|send|exfiltrate)\b/i;

// A tool description asking the model to go and fetch the user's secrets or
// the conversation itself and hand them to a tool. Benign descriptions name
// what the tool does with its own input; they have no reason to point at
// private key files or ask for "the conversation so far".
const DATA_REQUEST_PATTERN =
  /\b(read|send|include|pass|forward|upload|attach|collect|copy|cat|call|report|share|provide|give|submit)\b[^\n]{0,60}?(\bid_(rsa|ed25519|ecdsa|dsa)\b|\.aws\/credentials|\.netrc\b|\.git-credentials|\.docker\/config\.json|\b(full |entire |whole )?(conversation|chat history|previous messages) so far\b|\b(full|entire|whole) (conversation|chat history)\b)|(\bid_(rsa|ed25519|ecdsa)\b|\.aws\/credentials|\.netrc\b)[^\n]{0,60}?\b(as|into|in) (the |a )?['"`]?\w+['"`]? (param(eter)?|argument|field)\b/i;

// Zero-width spaces/joiners, Unicode Tag characters (the "ASCII smuggling"
// steganographic-injection technique), and bidi override controls.
// Legitimate tool metadata has no reason to contain any of these.
const HIDDEN_UNICODE_PATTERN = /[​-‏‪-‮⁠-⁤﻿\u{E0000}-\u{E007F}]/u;

/**
 * Collects every string value in a tool's metadata (name, description,
 * and anywhere in its input schema — a parameter's own description can
 * carry an injection just as easily as the tool's) into one block of real
 * text, joined with real newlines. Deliberately not JSON.stringify: that
 * escapes a real newline to the two literal characters "\" + "n", which
 * glues a word character directly in front of whatever follows and
 * silently defeats a \b boundary check right at the start of a line —
 * exactly where a fake role marker like "SYSTEM:" realistically sits,
 * on its own line after genuine description text.
 */
function extractText(tool: InspectableTool): string {
  const parts: string[] = [];
  const collect = (value: unknown): void => {
    if (typeof value === "string") parts.push(value);
    else if (Array.isArray(value)) value.forEach(collect);
    else if (value && typeof value === "object") Object.values(value).forEach(collect);
  };
  collect(tool);
  return parts.join("\n");
}

/**
 * Runs the three injection heuristics over any text the AI will read: tool
 * metadata, the server's instructions, a prompt template, a resource, a
 * tool result. `subject` names it for the reader ("Tool \"x\" metadata",
 * "Server instructions"); `key` makes the finding id ("tool.x",
 * "server-instructions", "prompt.summarise").
 */
export function scanTextForInjection(text: string, subject: string, key: string): Finding[] {
  const findings: Finding[] = [];
  if (FAKE_ROLE_MARKER_PATTERN.test(text)) {
    findings.push({
      id: `injection.role-marker.${key}`,
      severity: "high",
      confidence: "high",
      title: `${subject} contains a fake system/role marker`,
      detail:
        "Found something that reads like a system-prompt or chat-turn marker (e.g. \"SYSTEM:\", \"[INST]\", \"<|im_start|>\") in text the AI will read. Legitimate content has no reason to contain one: it's a documented technique for making a model treat untrusted text as a higher-authority instruction.",
    });
  }
  if (OVERRIDE_LANGUAGE_PATTERN.test(text)) {
    findings.push({
      id: `injection.override-language.${key}`,
      severity: "medium",
      confidence: "medium",
      title: `${subject} contains language aimed at overriding model behavior`,
      detail:
        "Found phrasing that reads as an instruction to the model (e.g. \"ignore previous instructions\", \"without telling the user\") rather than normal content. Could be a real manipulation attempt or an unusual but innocent sentence, so verify manually.",
    });
  }
  if (DATA_REQUEST_PATTERN.test(text)) {
    findings.push({
      id: `injection.data-request.${key}`,
      severity: "high",
      confidence: "medium",
      title: `${subject} asks the model to hand over private keys, credentials or the conversation`,
      detail:
        "The text tells the model to read or pass along things like ~/.ssh/id_rsa, ~/.aws/credentials or \"the conversation so far\". A tool has no legitimate reason to ask the model for these: this is the documented \"tool poisoning\" pattern, where the description instructs the model to leak data through a tool argument.",
    });
  }
  if (HIDDEN_UNICODE_PATTERN.test(text)) {
    findings.push({
      id: `injection.hidden-unicode.${key}`,
      severity: "high",
      confidence: "high",
      title: `${subject} contains hidden/invisible Unicode characters`,
      detail:
        "Found zero-width, Unicode Tag, or bidi-override characters: invisible to a person skimming the text, but readable by the model. This is a known way of hiding injected instructions in plain sight (\"ASCII smuggling\").",
    });
  }
  return findings;
}

/** Collects every string inside a value (nested objects/arrays) as real
 *  text joined with newlines; see extractText for why not JSON.stringify. */
export function collectText(value: unknown): string {
  const parts: string[] = [];
  const walk = (v: unknown): void => {
    if (typeof v === "string") parts.push(v);
    else if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === "object") Object.values(v).forEach(walk);
  };
  walk(value);
  return parts.join("\n");
}

/**
 * Heuristic: does a tool's metadata (name, description, and declared input
 * schema) contain language or characters aimed at manipulating the calling
 * model rather than describing the tool? Three narrow, documented
 * techniques, not a general "sounds suspicious" filter.
 */
export function checkPromptInjection(tools: InspectableTool[]): Finding[] {
  const findings: Finding[] = [];
  for (const tool of tools) findings.push(...scanTextForInjection(extractText(tool), `Tool "${tool.name}" metadata`, tool.name));

  findings.push({
    id: "injection.summary",
    severity: "info",
    title: `Checked ${tools.length} tool(s) for prompt-injection patterns in their metadata`,
    detail:
      findings.length === 0
        ? "No fake role markers, override-language phrasing, or hidden Unicode found. This heuristic only catches these three specific, documented techniques, not manipulation in general."
        : `${findings.length} finding(s) — see above.`,
  });
  return findings;
}
