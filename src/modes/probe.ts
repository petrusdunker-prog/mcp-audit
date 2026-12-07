import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import type { AuditReport, Finding } from "../types.js";
import { VERSION } from "../version.js";
import { redactReport } from "../mask.js";
import { NARROW_NAME_PATTERN, MUTATING_ACTION_PATTERN } from "../checks/permissionCheck.js";
import { generateMalformedArgSets, findingForOutcome, type ProbeOutcome } from "../checks/dynamicCheck.js";
import { scanTextForInjection, collectText } from "../checks/injectionCheck.js";
import { connectWithTimeout, classifyConnectError, listAllPages, truncatedListFinding } from "./liveIntrospect.js";

export interface ProbeTarget {
  command: string;
  args?: string[];
  /** Explicit consent to call tools that may change data or spend money.
   *  Arguments are still always malformed. */
  allowWrites?: boolean;
}

const CALL_TIMEOUT_MS = 5000;
const RATE_LIMIT_CALL_COUNT = 10;

// Words that suggest a tool sends, spends or publishes something, on top of
// the permission check's create/update/delete verbs. Any of these in a
// tool's name or description keeps it out of automatic probing.
const SIDE_EFFECT_PATTERN =
  /\b(send|sends|sending|email|e-mail|sms|notify|pay|pays|payment|charge|charges|purchase|buy|order|orders|checkout|transfer|post|posts|publish|publishes|deploy|deploys|book|books|invite|invites|subscribe|refund|mint)\b/i;

interface ToolInfo {
  name: string;
  description?: string;
  inputSchema?: unknown;
  annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean };
}

export type ProbeDecision = { probe: true; why: string } | { probe: false; why: string };

/**
 * Decides whether a tool may be called automatically. Annotations are
 * untrusted hints written by the server itself (the MCP spec says so), so
 * they can only VETO a call, never grant one: a malicious server could
 * label a dangerous tool readOnlyHint:true.
 *  - declares destructiveHint:true or readOnlyHint:false -> skip
 *  - name doesn't look read-only -> skip (even if annotated read-only)
 *  - name/description mentions mutating or side-effect words -> skip
 *  - otherwise -> probe
 * --allow-writes overrides every skip, by explicit user consent.
 */
export function decideProbe(tool: ToolInfo, allowWrites = false): ProbeDecision {
  const ann = tool.annotations ?? {};
  const text = `${tool.name.replace(/[_-]/g, " ")} ${tool.description ?? ""}`;
  let skipWhy: string | undefined;

  if (ann.destructiveHint === true) skipWhy = "declares itself destructive";
  else if (ann.readOnlyHint === false) skipWhy = "declares it is not read-only";
  else if (!NARROW_NAME_PATTERN.test(tool.name)) skipWhy = "name doesn't look read-only";
  else if (MUTATING_ACTION_PATTERN.test(text) || SIDE_EFFECT_PATTERN.test(text))
    skipWhy = "name/description mentions changing, sending or spending something";

  if (skipWhy === undefined) return { probe: true, why: "read-only name, no side-effect words" };
  if (allowWrites) return { probe: true, why: `${skipWhy}, called because --allow-writes was given` };
  return { probe: false, why: skipWhy };
}

/**
 * Classifies one call. A JSON-RPC error response means the server stayed up
 * and answered, which is a rejection. Only a dropped connection is a crash,
 * and a timeout is reported as "slow", since slow and crashed are not the
 * same thing.
 */
/** Every response text a probed tool returned, scanned for injection once
 *  per tool after probing. */
const resultTexts = new Map<string, string[]>();

async function callAndClassify(
  client: Client,
  toolName: string,
  args: Record<string, unknown>
): Promise<ProbeOutcome> {
  try {
    const result = await client.callTool({ name: toolName, arguments: args }, undefined, {
      timeout: CALL_TIMEOUT_MS,
    });
    const texts = resultTexts.get(toolName) ?? [];
    texts.push(collectText(result.content));
    resultTexts.set(toolName, texts);
    if (result.isError) {
      return { kind: "rejected", detail: "Tool returned isError: true." };
    }
    return { kind: "accepted", detail: "Tool returned a success result." };
  } catch (err) {
    const message = String(err instanceof Error ? err.message : err).slice(0, 150);
    if (err instanceof McpError) {
      if (err.code === ErrorCode.RequestTimeout) {
        return { kind: "slow", detail: `No response within ${CALL_TIMEOUT_MS}ms.` };
      }
      if (err.code === ErrorCode.ConnectionClosed) {
        return { kind: "crashed", detail: `Connection dropped: ${message}` };
      }
      return { kind: "rejected", detail: `Rejected with: ${message}` };
    }
    return { kind: "crashed", detail: `Did not complete cleanly: ${message}` };
  }
}

/**
 * Dynamic probing: the only mode that actually calls tools, so a call can
 * have a real side effect. Rails:
 *  - stdio only (no --url): you launch the target yourself, locally.
 *  - only tools that pass decideProbe() are called; everything skipped is
 *    listed with the reason. --allow-writes is the only way past it.
 *  - every argument is deliberately malformed, derived from the tool's own
 *    schema, never real-looking data.
 *  - the rate-limit burst only sends input that should be rejected, so it
 *    is never 10 real executions of a tool.
 */
export async function auditProbe(target: ProbeTarget): Promise<AuditReport> {
  const transport = new StdioClientTransport({ command: target.command, args: target.args ?? [] });
  const client = new Client({ name: "mcp-audit", version: VERSION });
  const findings: Finding[] = [];
  const report = (): AuditReport =>
    redactReport({
      target: `${target.command} ${(target.args ?? []).join(" ")}`.trim(),
      mode: "live",
      findings,
    });

  try {
    try {
      await connectWithTimeout(client, transport);
    } catch (err) {
      const failure = classifyConnectError(err);
      findings.push({
        id: "probe.connect-failed",
        severity: "medium",
        incomplete: true,
        title: "Probe INCOMPLETE: could not start or connect to the server",
        detail: `Nothing was probed, so this is NOT a clean result. Reason: ${
          failure.kind === "unreachable" ? failure.reason : `HTTP ${failure.status}`
        }`,
      });
      return report();
    }

    const list = await listAllPages<ToolInfo>((cursor) => client.listTools(cursor ? { cursor } : undefined), "tools");
    const tools = list.items;
    if (list.truncated) findings.push(truncatedListFinding("tools", "probe", tools.length));
    const decisions = tools.map((t) => ({ tool: t, decision: decideProbe(t, target.allowWrites) }));
    const probeable = decisions.filter((d) => d.decision.probe).map((d) => d.tool);
    const skipped = decisions.filter((d) => !d.decision.probe);

    findings.push({
      id: "probe.scope",
      severity: "info",
      title: `Probing ${probeable.length} of ${tools.length} tool(s)${target.allowWrites ? " (--allow-writes)" : ""}`,
      detail:
        (probeable.length === 0
          ? "No tool passed the safety rules, so nothing was called."
          : `Called: ${probeable.map((t) => t.name).join(", ")}.`) +
        (skipped.length > 0
          ? ` Skipped: ${skipped.map((s) => `${s.tool.name} (${s.decision.why})`).join("; ")}. Re-run with --allow-writes only if you are sure calling them is harmless.`
          : ""),
    });

    let callCount = 0;
    let crashedOn: string | undefined;

    for (const tool of probeable) {
      if (crashedOn) break;
      const argSets = generateMalformedArgSets(
        tool.inputSchema as { required?: string[]; properties?: Record<string, { type?: string }> } | undefined
      );

      if (argSets.length === 0) {
        findings.push({
          id: `probe.no-required-fields.${tool.name}`,
          severity: "info",
          title: `Tool "${tool.name}" declares no required fields — skipped`,
          detail: "Nothing to violate: this tool's schema has no required properties, so there's no malformed-input case to construct.",
        });
        continue;
      }

      for (const argSet of argSets) {
        callCount++;
        const outcome = await callAndClassify(client, tool.name, argSet.args);
        const finding = findingForOutcome(tool.name, argSet, outcome);
        if (finding) findings.push(finding);
        if (outcome.kind === "crashed") {
          crashedOn = tool.name;
          break;
        }
      }
    }

    for (const [tool, texts] of resultTexts) {
      findings.push(...scanTextForInjection(texts.join("\n"), `Tool "${tool}" result`, `tool-result.${tool}`));
    }
    resultTexts.clear();

    if (crashedOn) {
      findings.push({
        id: "probe.stopped-after-crash",
        severity: "medium",
        title: `Probe INCOMPLETE: stopped after "${crashedOn}" dropped the connection`,
        detail: "Every later call would fail on the dead connection, so the remaining tools and the rate-limit check were NOT tested.",
      });
    } else {
      // Burst only against a tool with required fields, sending {} (missing
      // all of them). A correct server rejects that before doing any work,
      // so the burst never becomes 10 real executions.
      const burstTool = probeable.find((t) => generateMalformedArgSets(t.inputSchema as never).length > 0);
      if (!burstTool) {
        findings.push({
          id: "probe.rate-limit-skipped",
          severity: "info",
          title: "Rate-limit check skipped",
          detail: "No probed tool has required fields, so a burst would have meant 10 real, valid calls. Not done on purpose.",
        });
      } else {
        let sawRateLimitSignal = false;
        let errors = 0;
        const start = Date.now();
        for (let i = 0; i < RATE_LIMIT_CALL_COUNT; i++) {
          try {
            const result = await client.callTool({ name: burstTool.name, arguments: {} }, undefined, {
              timeout: CALL_TIMEOUT_MS,
            });
            if (/rate.?limit|429|too many requests|throttle/i.test(JSON.stringify(result))) sawRateLimitSignal = true;
          } catch (err) {
            errors++;
            const message = String(err instanceof Error ? err.message : err);
            if (/rate.?limit|429|too many requests|throttle/i.test(message)) sawRateLimitSignal = true;
          }
        }
        const elapsedMs = Date.now() - start;
        findings.push({
          id: "probe.rate-limit",
          severity: sawRateLimitSignal ? "info" : "low",
          title: sawRateLimitSignal
            ? `Rate-limiting observed within ${RATE_LIMIT_CALL_COUNT} rapid calls`
            : `No rate-limiting observed within ${RATE_LIMIT_CALL_COUNT} rapid calls`,
          detail: `Called "${burstTool.name}" ${RATE_LIMIT_CALL_COUNT} times back-to-back with its required fields missing, in ${elapsedMs}ms (${errors} error response(s)). ${
            sawRateLimitSignal
              ? "At least one response mentioned rate-limiting/throttling explicitly."
              : "No response mentioned rate-limiting/throttling. That doesn't mean none exists (it may trigger at higher volume), but nothing showed up at this small scale."
          }`,
        });
      }
    }

    findings.push({
      id: "probe.summary",
      severity: "info",
      title: `Made ${callCount} probe call(s) across ${probeable.length} tool(s)`,
      detail: "Only deliberately malformed input was sent. See README for exactly what this does and does not cover.",
    });
    return report();
  } finally {
    await client.close().catch(() => {});
  }
}
