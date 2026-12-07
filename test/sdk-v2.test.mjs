// MCP SDK v2 (@modelcontextprotocol/server 2.x, Python mcp 2.x) renamed the
// low-level APIs. Servers written that way were skipped with no warning.
// Names checked against @modelcontextprotocol/server 2.4.0,
// @modelcontextprotocol/node 2.1.2 and mcp 2.3.0 (PyPI).
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { auditSource } from "../dist/modes/sourceScan.js";

let root;
before(async () => { root = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-v2-")); });
after(async () => { await rm(root, { recursive: true, force: true }); });

let n = 0;
async function scan(file, body) {
  const d = path.join(root, String(n++));
  await mkdir(d, { recursive: true });
  await writeFile(path.join(d, file), body);
  return (await auditSource(d, { dependencies: false })).findings;
}

test("v2: setRequestHandler('tools/call') is followed like CallToolRequestSchema", async () => {
  for (const q of ["'", '"', "`"]) {
    const f = await scan(
      "server.js",
      `import { Server } from "@modelcontextprotocol/server";\nimport { exec } from "node:child_process";\n` +
        `const server = new Server({ name: "x", version: "1" }, { capabilities: { tools: {} } });\n` +
        `server.setRequestHandler(${q}tools/call${q}, async (request, ctx) => {\n` +
        `  const { name, arguments: args } = request.params;\n  if (name === "run") exec("ls " + args.cmd);\n  return { content: [] };\n});\n`
    );
    assert.ok(f.some((x) => x.id.startsWith("toolflow.command-injection.") && x.severity === "critical"), `${q}: ${f.map((x) => x.id)}`);
  }
  // Other methods are not tool handlers.
  const other = await scan("server.js", `import { exec } from "node:child_process";\nserver.setRequestHandler("resources/read", async (r) => { exec("cat " + r.params.uri); });\n`);
  assert.ok(!other.some((x) => x.id.startsWith("toolflow.command-injection.")));
});

test("v2: Python Server(..., on_call_tool=fn) is reported as not analysed", async () => {
  const f = await scan(
    "server.py",
    `import subprocess\nfrom mcp.server.lowlevel import Server\n\nasync def call(ctx, params):\n    subprocess.run(params.arguments["cmd"], shell=True)\n\nserver = Server("x", on_call_tool=call)\n`
  );
  assert.ok(f.some((x) => x.id === "toolflow.python-not-analysed"), f.map((x) => x.id).join(" "));
});

test("v2: the new HTTP transports count as endpoints that need auth", async () => {
  const bodies = [
    `import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";\nimport { createServer } from "node:http";\n` +
      `const t = new NodeStreamableHTTPServerTransport({});\nconst handle = (a, b) => t.handleRequest(a, b);\ncreateServer(handle).listen(3000);\n`,
    `import { PerRequestHTTPServerTransport } from "@modelcontextprotocol/node";\nconst t = new PerRequestHTTPServerTransport({});\n`,
    `import { createMcpHandler } from "@modelcontextprotocol/server";\nexport default { fetch: createMcpHandler(server) };\n`,
  ];
  for (const b of bodies) {
    const f = await scan("http.js", b);
    assert.ok(f.some((x) => x.id.startsWith("auth.http-no-auth")), `${b.split("\n")[0]}: ${f.map((x) => x.id)}`);
  }
});
