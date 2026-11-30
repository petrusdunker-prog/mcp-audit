// Phase 11 "done when": a repo with every kind of planted leak gets 100% of
// them flagged, a repo full of placeholders gets zero alerts, and no secret
// value appears in any output format. Everything is built at runtime.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const ENV = { ...process.env, MCP_AUDIT_OSV_URL: "http://127.0.0.1:1/x", MCP_AUDIT_OSV_TIMEOUT_MS: "100" };
const rnd = (n, seed = 0) => Array.from({ length: n }, (_, i) => "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vWxYz"[(i * 7 + n + seed) % 32]).join("");
const git = (cwd, ...a) => execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { cwd, stdio: "pipe" });
const jwt = (p) => [Buffer.from('{"alg":"HS256"}').toString("base64url"), Buffer.from(JSON.stringify(p)).toString("base64url"), rnd(43, 5)].join(".");

const LEAKS = {
  openai: "sk-" + "proj-" + rnd(64, 1),
  anthropic: "sk-" + "ant-api03-" + rnd(93, 2) + "AA",
  aws: "AKIA" + "Q3EGRTYH5VZKLMNP",
  supabase: jwt({ role: "service_role", iss: "supabase" }),
  stripe: "sk_" + "live_" + rnd(30, 3),
  groq: "gsk_" + rnd(52, 4),
  db: "postgres" + "ql://app:" + rnd(18, 6) + "@db.acme-corp.net/app",
  historyOnly: "sk-" + "ant-api03-" + rnd(93, 7) + "AA",
  mcpToken: rnd(28, 8),
  bundle: "sk-" + "proj-" + rnd(64, 9),
};

let leaky, clean;
before(async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-p11-"));
  leaky = path.join(root, "leaky");
  clean = path.join(root, "clean");
  const put = async (base, rel, body) => { await mkdir(path.dirname(path.join(base, rel)), { recursive: true }); await writeFile(path.join(base, rel), body); };

  await mkdir(leaky, { recursive: true });
  git(leaky, "init", "-q");
  await put(leaky, "src/old.ts", `export const k = "${LEAKS.historyOnly}";\n`);
  git(leaky, "add", "."); git(leaky, "commit", "-q", "-m", "oops");
  await rm(path.join(leaky, "src/old.ts"));
  await put(leaky, "src/config.ts", [`export const openai = "${LEAKS.openai}";`, `export const anthropic = "${LEAKS.anthropic}";`, `export const aws = "${LEAKS.aws}";`, `export const sb = "${LEAKS.supabase}";`, `export const stripe = "${LEAKS.stripe}";`, `export const groq = "${LEAKS.groq}";`, `export const db = "${LEAKS.db}";`].join("\n") + "\n");
  await put(leaky, ".mcp.json", JSON.stringify({ mcpServers: { svc: { command: "x", env: { SERVICE_TOKEN: LEAKS.mcpToken } } } }));
  await put(leaky, "web/src/app.ts", "const k = import.meta.env.VITE_OPENAI_API_KEY;\n");
  await put(leaky, "dist/assets/index-1a2b.js", `var k="${LEAKS.bundle}";`);
  await put(leaky, ".env", "API_KEY=abc123\n");
  git(leaky, "add", "-A"); git(leaky, "add", "-f", ".env"); git(leaky, "commit", "-q", "-m", "more");

  await mkdir(clean, { recursive: true });
  git(clean, "init", "-q");
  await put(clean, "src/config.ts", ['export const openai = process.env.OPENAI_API_KEY;', 'export const example = "sk-proj-your-key-here-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";', 'export const aws = "AKIAIOSFODNN7EXAMPLE";', `export const anon = "${jwt({ role: "anon" })}";`, 'export const db = "postgres://postgres:postgres@localhost:5432/dev";'].join("\n") + "\n");
  await put(clean, ".mcp.json", JSON.stringify({ mcpServers: { svc: { command: "x", env: { SERVICE_TOKEN: "${SERVICE_TOKEN}" } } } }));
  await put(clean, "web/src/app.ts", "const k = import.meta.env.VITE_SUPABASE_ANON_KEY;\n");
  await put(clean, ".gitignore", ".env*\n!.env.example\n");
  await put(clean, ".env", "OPENAI_API_KEY=abc123\n");
  await put(clean, ".env.example", "OPENAI_API_KEY=\n");
  git(clean, "add", "-A"); git(clean, "commit", "-q", "-m", "x");
});
after(async () => { await rm(path.dirname(leaky), { recursive: true, force: true }); });

const scan = (dir, fmt) => execFileSync("node", [CLI, "scan", dir, "--history", "--format", fmt], { encoding: "utf-8", env: ENV, stdio: "pipe" });

test("phase 11: every planted leak is flagged", () => {
  const r = JSON.parse(scan(leaky, "json"));
  const has = (re) => r.findings.some((f) => re.test(f.id) && f.severity !== "info");
  const expected = {
    openai: /^secret\.known\.openai-api-key\./, anthropic: /^secret\.known\.anthropic-api-key\./, aws: /^secret\.known\.aws-access-key-id\./,
    supabase: /^secret\.known\.supabase-service-role-jwt\./, stripe: /^secret\.known\.stripe-live-key\./, groq: /^secret\.known\.groq-api-key\./,
    db: /^secret\.known\.database-url-with-password\./, historyOnly: /^history\.secret\.anthropic-api-key\./,
    mcpToken: /^mcpconfig\.literal-credential\./, publicVar: /^frontend\.public-secret-var\.VITE_OPENAI_API_KEY$/,
    bundle: /^frontend\.bundle-secret\.openai-api-key\./, committedEnv: /^envfile\.committed\..env$/,
  };
  const missed = Object.entries(expected).filter(([, re]) => !has(re)).map(([k]) => k);
  assert.deepEqual(missed, [], `missed: ${missed.join(", ")}`);
});

test("phase 11: a repo full of placeholders, references and public keys gets zero alerts", () => {
  const r = JSON.parse(scan(clean, "json"));
  const alerts = r.findings.filter((f) => f.severity !== "info" && !f.id.startsWith("deps."));
  assert.deepEqual(alerts.map((f) => f.title), []);
});

for (const fmt of ["text", "json", "sarif"]) {
  test(`phase 11: no planted secret value appears in --format ${fmt}`, () => {
    const out = scan(leaky, fmt);
    for (const [name, v] of Object.entries(LEAKS)) assert.ok(!out.includes(v), `${fmt} output contains the ${name} value`);
  });
}
