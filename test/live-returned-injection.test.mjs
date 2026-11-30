// Phase 12 step 5: prompt injection in what a server returns (instructions,
// prompts, resources, tool results), against a real stdio MCP server.
import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { auditLive } from "../dist/index.js";
import { auditProbe } from "../dist/modes/probe.js";

const server = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "test-fixtures", "live-returned-injection", "server.ts");
const inj = (r) => r.findings.filter((f) => /^injection\.(role-marker|override-language|hidden-unicode)\./.test(f.id)).map((f) => f.id).sort();

test("live: injection in server instructions and prompt content is found; resources only with --read-resources", async () => {
  const basic = await auditLive({ command: "npx", args: ["tsx", server] });
  assert.deepEqual(inj(basic), ["injection.override-language.prompt-content.daily_summary", "injection.role-marker.server-instructions"]);
  assert.match(basic.findings.find((f) => f.id === "injection.returned-text-summary").detail, /--read-resources/);

  const full = await auditLive({ command: "npx", args: ["tsx", server], readResources: true });
  assert.ok(inj(full).includes("injection.hidden-unicode.resource-content.fixture://readme"));
});

test("probe: injection in a tool's result is found", async () => {
  const r = await auditProbe({ command: "npx", args: ["tsx", server] });
  const ids = inj(r);
  assert.ok(ids.includes("injection.role-marker.tool-result.get_weather"), ids.join(", "));
  assert.ok(ids.includes("injection.override-language.tool-result.get_weather"));
});

test("live + probe: the clean twin raises no injection findings", async () => {
  const live = await auditLive({ command: "npx", args: ["tsx", server, "--clean"], readResources: true });
  const probe = await auditProbe({ command: "npx", args: ["tsx", server, "--clean"] });
  assert.deepEqual([...inj(live), ...inj(probe)], []);
});
