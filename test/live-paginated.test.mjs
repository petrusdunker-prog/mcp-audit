// 0.6.0: live and probe read only the first page of tools/prompts/resources,
// so a server could put a poisoned tool on page two.
import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { auditLive, listAllPages, MAX_LIST_PAGES } from "../dist/modes/liveIntrospect.js";
import { auditProbe } from "../dist/modes/probe.js";

const server = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "test-fixtures", "live-paginated", "server.ts");
const ids = (r) => r.findings.map((f) => f.id);

test("pages: listAllPages follows cursors, stops on a repeat and at the page cap", async () => {
  const two = await listAllPages(async (c) => (c ? { tools: [2] } : { tools: [1], nextCursor: "b" }), "tools");
  assert.deepEqual(two, { items: [1, 2], truncated: false, pages: 2 });
  const repeat = await listAllPages(async () => ({ tools: [1], nextCursor: "same" }), "tools");
  assert.equal(repeat.truncated, true);
  assert.equal(repeat.pages, 2);
  let n = 0;
  const endless = await listAllPages(async () => ({ tools: [n], nextCursor: String(++n) }), "tools");
  assert.equal(endless.truncated, true);
  assert.equal(endless.items.length, MAX_LIST_PAGES);
});

test("pages: live sees the tool, prompt and resource on page two", async () => {
  const r = await auditLive({ command: "npx", args: ["tsx", server] });
  const found = ids(r);
  assert.match(r.findings.find((f) => f.id === "live.tools-discovered").title, /2 tool/);
  for (const what of ["archive_notes", "late_prompt", "late"]) assert.ok(found.some((i) => i.includes(what) && i.startsWith("injection.")), `${what}: ${found}`);
  assert.ok(!found.some((i) => i.includes("list-truncated")));
});

test("pages: a list that never ends is reported, by live and probe", async () => {
  const live = await auditLive({ command: "npx", args: ["tsx", server, "--loop"] });
  for (const what of ["tools", "prompts", "resources"]) assert.ok(ids(live).includes(`live.list-truncated.${what}`), ids(live).join(" "));
  const probe = await auditProbe({ command: "npx", args: ["tsx", server, "--loop"] });
  assert.ok(ids(probe).includes("probe.list-truncated.tools"), ids(probe).join(" "));
});
