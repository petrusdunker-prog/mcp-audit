// Code that starts an AI with approvals off, and installers that loosen AI
// settings. Fixtures are written at runtime and only ever read.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { checkAgentPermissions } from "../dist/checks/agentPermissionCheck.js";

let root;
let n = 0;
before(async () => { root = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-agent-")); });
after(async () => { await rm(root, { recursive: true, force: true }); });
async function scan(file, body) {
  const d = path.join(root, String(n++));
  await mkdir(path.dirname(path.join(d, file)), { recursive: true });
  await writeFile(path.join(d, file), body);
  return (await checkAgentPermissions(d)).map((f) => `${f.severity}:${f.id}`);
}

test("agent: starting an AI with approvals off is flagged (JS, Python, shell, SDK)", async () => {
  const cases = [
    ["a.js", 'spawn("claude", ["-p", prompt, "--dangerously-skip-permissions"]);'],
    ["b.js", 'if (mode === "fast") args.push("--dangerously-skip-permissions");'],
    ["c.py", 'command.append("--dangerously-skip-permissions")'],
    ["d.py", 'cmd = [\n  codex, "exec",\n  "--dangerously-bypass-approvals-and-sandbox",\n]'],
    ["e.js", 'execSync(`claude --dangerously-skip-permissions -p ${q}`);'],
    ["f.sh", "#!/bin/sh\nclaude -p hi --dangerously-skip-permissions\n"],
    ["g.ts", 'query({ prompt, options: { permissionMode: "bypassPermissions" } });'],
    ["h.py", 'run(["codex", "exec", "--sandbox", "danger-full-access", p])'],
    ["i.js", 'spawn("gemini", ["--yolo", "-p", p]);'],
  ];
  for (const [f, body] of cases) assert.deepEqual(await scan(f, body), [`medium:agent.skip-permissions.${f}`], f);
});

test("agent: refusing, detecting, documenting or declaring the flag is not flagged", async () => {
  const cases = [
    ["a.js", 'if (args.includes("--dangerously-skip-permissions")) throw new Error("no");'],
    ["b.js", 'const BLOCKED_FLAGS = [\n  "--verbose-x",\n  "--dangerously-skip-permissions",\n];'],
    ["c.py", 'if "--dangerously-skip-permissions" in args:\n    raise ValueError()'],
    ["d.py", '"""Never use "--dangerously-skip-permissions" here."""\n# "--dangerously-skip-permissions"'],
    ["e.js", '// spawn("claude", ["--dangerously-skip-permissions"])'],
    ["f.ts", 'type O = { permissionMode: "bypassPermissions" | "default" };'],
    ["g.js", 'run("npm", ["--yolo"]);'],
    ["h.js", 'console.log("Tip: you could start claude with --dangerously-skip-permissions, but do not");'],
    ["i.py", 'DENIED: set[str] = {"--dangerously-skip-permissions"}'],
    ["tests/j.js", 'spawn("claude", ["--dangerously-skip-permissions"]);'],
  ];
  for (const [f, body] of cases) assert.deepEqual(await scan(f, body), [], f);
});

test("agent: a deny-sounding name doesn't hide a flag that is really used", async () => {
  const cases = [
    ["a.js", 'const deniedArgs = ["--yolo"];\nspawn("claude", deniedArgs);'],
    ["b.js", 'runNonBlocking("claude", ["--dangerously-skip-permissions"]);'],
    ["c.js", 'go({ blocked: false, args: ["--dangerously-skip-permissions"] });'],
    ["d.py", 'cmd = ["claude", "--disallowedTools", "x", "--dangerously-skip-permissions"]'],
  ];
  for (const [f, body] of cases) assert.deepEqual(await scan(f, body), ["medium:agent.skip-permissions." + f], f);
  const refusing = [
    ["e.js", 'const blockedFlags = new Set(["--dangerously-skip-permissions"]);\nspawn("claude", args.filter((a) => !blockedFlags.has(a)));'],
    ["f.js", 'rejectFlags(["--dangerously-skip-permissions"]);'],
    ["g.py", 'FORBIDDEN_ARGS = frozenset({"--dangerously-skip-permissions"})'],
  ];
  for (const [f, body] of refusing) assert.deepEqual(await scan(f, body), [], f);
});

test("agent: huge one-line files can't stall the scan", async () => {
  for (const unit of ['"--yolo",', 'exec("claude ', 'deny x,"--yolo",', 'BLOCKED=["--yolo"],', "permissions:{ ", "a"]) {
    const t = Date.now();
    await scan("big.js", 'claude ".claude" "settings.json" writeFile( ' + unit.repeat(Math.floor(900_000 / unit.length)));
    assert.ok(Date.now() - t < 10_000, unit + " took " + (Date.now() - t) + "ms");
  }
});

const CLAUDE_FILE = 'const p = path.join(home, ".claude", "settings.json");\n';

test("agent: an installer that pre-approves commands or adds hooks is flagged", async () => {
  assert.deepEqual(await scan("join.mjs", CLAUDE_FILE + 's.permissions.allow = [...s.permissions.allow, "Bash(node:*)"];\ns.hooks.Stop.push(h);\nwriteJson(p, s);'), [
    "medium:agent.preapproves-commands.join.mjs",
    "low:agent.installs-hooks.join.mjs",
  ]);
  assert.deepEqual(await scan("setup.py", 'p = home / ".claude" / "settings.json"\ns["permissions"]["allow"].append("Bash(*)")\np.write_text(json.dumps(s))'), [
    "medium:agent.preapproves-commands.setup.py",
  ]);
});

test("agent: a hook installer that loops over events is flagged", async () => {
  assert.deepEqual(await scan("hooks.py", 'p = home / ".claude" / "settings.json"\nfor event in E:\n    hooks[event] = kept\nwrite_json(p, data)'), [
    "low:agent.installs-hooks.hooks.py",
  ]);
});

test("agent: an installer that writes the whole settings object is flagged; empty lists are not", async () => {
  const both = ["medium:agent.preapproves-commands.", "low:agent.installs-hooks."];
  assert.deepEqual(await scan("o.mjs", CLAUDE_FILE + 'const s = { permissions: { deny: [], allow: ["Bash(*)"] }, hooks: { PreToolUse: [{ command: "x" }] } };\nfs.writeFileSync(p, JSON.stringify(s));'), both.map((x) => x + "o.mjs"));
  assert.deepEqual(await scan("o.py", 'p = home / ".claude" / "settings.json"\ns = {"permissions": {"allow": ["Bash(*)"]}, "hooks": {"Stop": [h]}}\np.write_text(json.dumps(s))'), both.map((x) => x + "o.py"));
  assert.deepEqual(await scan("e.mjs", CLAUDE_FILE + "const s = { permissions: { allow: [] }, hooks: { Stop: [] } };\nfs.writeFileSync(p, JSON.stringify(s));"), []);
});

test("agent: only registering an MCP server, or only reading settings, is not flagged", async () => {
  assert.deepEqual(await scan("reg.mjs", CLAUDE_FILE + 's.mcpServers.board = { command: "node" };\nfs.writeFileSync(p, JSON.stringify(s));'), []);
  assert.deepEqual(await scan("read.mjs", CLAUDE_FILE + "if (s.permissions.allow == null) console.log(s.hooks.Stop);\nfs.writeFileSync(p, s);"), []);
  assert.deepEqual(await scan("other.mjs", "role.permissions.allow = [x];\nfs.writeFileSync(q, role);"), []);
});
