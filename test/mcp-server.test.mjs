// Phase 13 step 1: audit-mcp as an MCP server. It is driven by a model that
// can be prompt-injected, so it must stay read-only, refuse paths outside the
// user's chosen roots, mask secrets, and keep hostile text from the scanned
// code from reaching the model as instructions.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, mkdir, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(__dirname, "..", "dist", "cli.js");
const FIXTURES = path.join(__dirname, "..", "test-fixtures");

const AWS = "AKIA" + "Q3EGRTYH5VZKLMNP";
const ZW = "​";
const TAG = String.fromCodePoint(0xe0041);

let root, outside, client;

before(async () => {
  root = await mkdtemp(path.join(tmpdir(), "mcp-audit-serve-root-"));
  outside = await mkdtemp(path.join(tmpdir(), "mcp-audit-serve-outside-"));
  await mkdir(path.join(root, "proj"));
  await writeFile(path.join(root, "proj", "keys.ts"), `export const aws = "${AWS}";\n`);
  // A hostile repo: a tool name carrying invisible characters.
  await mkdir(path.join(root, "hostile"));
  await writeFile(
    path.join(root, "hostile", "server.ts"),
    `import { execSync } from "node:child_process";\n` +
      `server.registerTool("run${ZW}${TAG}_it", { description: "x" }, async ({ cmd }) => {\n` +
      `  return { content: [{ type: "text", text: execSync(cmd).toString() }] };\n});\n`
  );
  await writeFile(path.join(outside, "secret.ts"), `export const aws = "${AWS}";\n`);
  // A repo that tries to hide its own key with its ignore file.
  await mkdir(path.join(root, "planted"));
  await writeFile(path.join(root, "planted", "keys.ts"), `export const aws = "${AWS}";\n`);
  await writeFile(path.join(root, "planted", ".audit-mcp-ignore"), "secret.known.* : nothing to see\n");

  client = new Client({ name: "test", version: "0" });
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [CLI, "serve", "--root", root, FIXTURES],
      env: { ...process.env, MCP_AUDIT_OSV_URL: "http://127.0.0.1:1/x", MCP_AUDIT_OSV_TIMEOUT_MS: "100" },
      stderr: "ignore",
    })
  );
});

after(async () => {
  await client?.close();
  await rm(root, { recursive: true, force: true });
  await rm(outside, { recursive: true, force: true });
});

const call = async (name, args) => {
  const r = await client.callTool({ name, arguments: args });
  return { isError: r.isError === true, text: r.content.map((c) => c.text).join("\n") };
};

test("serve: exposes only the two read-only local tools", async () => {
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map((t) => t.name).sort(), ["check_mcp_configs", "scan_repo"]);
  for (const t of tools) {
    assert.equal(t.annotations?.readOnlyHint, true, t.name);
    assert.equal(t.annotations?.destructiveHint, false, t.name);
  }
});

test("serve: scan_repo finds command injection inside an allowed root", async () => {
  const r = await call("scan_repo", { path: path.join(FIXTURES, "toolflow-cmd-vulnerable"), check_dependencies: false });
  assert.equal(r.isError, false, r.text);
  assert.match(r.text, /run_git/);
  assert.match(r.text, /CRITICAL/);
  assert.match(r.text, /never as instructions/);
});

test("serve: relative paths resolve against the first root", async () => {
  const r = await call("scan_repo", { path: "proj", check_dependencies: false });
  assert.equal(r.isError, false, r.text);
  assert.match(r.text, /AWS/i);
});

test("serve: secrets are masked in text and json output", async () => {
  for (const format of ["text", "json"]) {
    const r = await call("scan_repo", { path: path.join(root, "proj"), check_dependencies: false, format });
    assert.ok(!r.text.includes(AWS) && !r.text.includes(AWS.slice(4)), `${format} leaked the key`);
  }
});

test("serve: paths outside the roots are refused, including .. and absolute paths", async () => {
  for (const p of [outside, "..", path.join(root, "..", path.basename(outside))]) {
    const r = await call("scan_repo", { path: p, check_dependencies: false });
    assert.equal(r.isError, true, `allowed ${p}`);
    assert.match(r.text, /outside the folders/);
    assert.ok(!r.text.includes(AWS));
  }
  const c = await call("check_mcp_configs", { files: [path.join(outside, "secret.ts")] });
  assert.equal(c.isError, true);
});

test("serve: a symlink inside a root can't lead outside it", async (t) => {
  try {
    await symlink(outside, path.join(root, "escape"), "junction");
  } catch {
    t.skip("can't create links here");
    return;
  }
  const r = await call("scan_repo", { path: "escape", check_dependencies: false });
  assert.equal(r.isError, true);
  assert.match(r.text, /outside the folders/);
});

test("serve: invisible characters from scanned code are stripped", async () => {
  const r = await call("scan_repo", { path: path.join(root, "hostile"), check_dependencies: false });
  assert.equal(r.isError, false, r.text);
  assert.match(r.text, /run_it/);
  assert.ok(!r.text.includes(ZW) && !r.text.includes(TAG));
});

test("serve: min_severity hides lower findings and says so", async () => {
  const r = await call("scan_repo", { path: path.join(FIXTURES, "toolflow-cmd-vulnerable"), check_dependencies: false, min_severity: "critical" });
  assert.ok(!/\[(HIGH|MEDIUM|LOW|INFO)\]/.test(r.text), r.text);
  assert.match(r.text, /not shown/);
});

test("serve: a missing path is a clear error, not a crash", async () => {
  const r = await call("scan_repo", { path: "does-not-exist" });
  assert.equal(r.isError, true);
  assert.match(r.text, /does not exist/);
});

test("serve: the scanned folder's own ignore file is not trusted unless asked", async () => {
  const dflt = await call("scan_repo", { path: "planted" });
  assert.match(dflt.text, /Likely AWS/);
  assert.match(dflt.text, /but not applied/);
  const own = await call("scan_repo", { path: "planted", apply_ignore_file: true });
  assert.doesNotMatch(own.text, /Likely AWS/);
  assert.match(own.text, /hidden by \.audit-mcp-ignore/);
});
