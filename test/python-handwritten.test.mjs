// Python MCP servers written without an SDK must be recognised and reported as
// not analysed, never passed over. Found on a real 20,000-line server.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { auditSource } from "../dist/modes/sourceScan.js";
import { isHandwrittenPythonServer } from "../dist/analysis/pythonTools.js";

let root;
before(async () => { root = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-pyhand-")); });
after(async () => { await rm(root, { recursive: true, force: true }); });

const IFS = 'import sys, json\ndef handle(m):\n    method = m.get("method")\n    if method == "tools/list":\n        return {"jsonrpc": "2.0", "result": {}}\n    if method == "tools/call":\n        return run(m)\nfor line in sys.stdin:\n    handle(json.loads(line))\n';
const TABLE = 'V = {"jsonrpc": "2.0"}\nH = {"tools/list": list_tools, "tools/call": self.call}\nreply = H[req["method"]](req)\n';
const MATCH = 'V = {"jsonrpc": "2.0"}\nmatch method:\n    case "tools/list":\n        pass\n    case "tools/call":\n        pass\n';
const CLIENT = 'send({"jsonrpc": "2.0", "method": "tools/list"})\nsend({"jsonrpc": "2.0", "method": "tools/call", "params": p})\n';

test("python: hand-written servers are recognised; clients and comments are not", () => {
  for (const c of [IFS, TABLE, MATCH]) assert.equal(isHandwrittenPythonServer(c), true, c);
  assert.equal(isHandwrittenPythonServer(CLIENT), false);
  assert.equal(isHandwrittenPythonServer('b = {"jsonrpc": "2.0"}\nh = {"tools/list": list_tools, "tools/call": call_tool}\nclient.send(b)\n'), false);
  assert.equal(isHandwrittenPythonServer('x = "jsonrpc"\n# if m == "tools/list":\n# if m == "tools/call":\n'), false);
});

test("python: a hand-written server next to some JS is reported as not analysed", async () => {
  const d = path.join(root, "mixed");
  await mkdir(d, { recursive: true });
  await writeFile(path.join(d, "broker.py"), IFS);
  await writeFile(path.join(d, "extension.js"), "module.exports = {};\n");
  const { findings } = await auditSource(d, { dependencies: false });
  const ids = findings.map((f) => f.id);
  assert.ok(ids.includes("toolflow.python-not-analysed.handwritten"));
  assert.ok(ids.includes("auth.python-handwritten"));
  assert.ok(!ids.includes("auth.transport-unknown"));
  assert.match(findings.find((f) => f.id === "toolflow.summary").detail, /^0 risky/);
});

test("python: a hand-written server inside tests/ is ignored", async () => {
  const d = path.join(root, "testonly");
  await mkdir(path.join(d, "tests"), { recursive: true });
  await writeFile(path.join(d, "tests", "fake_server.py"), IFS);
  const { findings } = await auditSource(d, { dependencies: false });
  assert.ok(!findings.some((f) => /handwritten/.test(f.id)));
});
