// Phase 11 step 4: secrets that end up in the browser. Fixtures are
// written at runtime with fake values and only ever read.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { checkFrontendExposure } from "../dist/checks/frontendCheck.js";

let root;
before(async () => { root = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-fe-")); });
after(async () => { await rm(root, { recursive: true, force: true }); });

async function repo(name, files) {
  const d = path.join(root, name);
  for (const [rel, body] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(d, rel)), { recursive: true });
    await writeFile(path.join(d, rel), body);
  }
  return d;
}
const rnd = (n) => Array.from({ length: n }, (_, i) => "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vWxYz"[(i * 7 + n) % 32]).join("");
const ANTHROPIC = "sk-" + "ant-api03-" + rnd(93) + "AA";
const anonJwt = [Buffer.from('{"alg":"HS256"}').toString("base64url"), Buffer.from('{"role":"anon","iss":"supabase"}').toString("base64url"), rnd(43)].join(".");

test("frontend: secret-named or always-secret public vars are flagged; publishable ones are not", async () => {
  const d = await repo("env", {
    ".env": [
      `VITE_OPENAI_API_KEY=${rnd(20)}`,
      `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=${rnd(20)}`,
      `NEXT_PUBLIC_SUPABASE_ANON_KEY=${rnd(20)}`,
      `NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_${rnd(20)}`,
      `VITE_FIREBASE_API_KEY=${rnd(20)}`,
      `NEXT_PUBLIC_MAPBOX_ACCESS_TOKEN=pk.${rnd(20)}`,
      `OPENAI_API_KEY=${rnd(20)}`,
      `# VITE_ADMIN_SECRET is no longer used`,
    ].join("\n"),
  });
  const names = (await checkFrontendExposure(d)).filter((f) => f.id.startsWith("frontend.public-secret-var.")).map((f) => f.id.split(".").pop());
  assert.deepEqual(names.sort(), ["NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY", "VITE_OPENAI_API_KEY"]);
});

test("frontend: code that READS a secret public var is flagged even with no .env value", async () => {
  const d = await repo("code", {
    "src/client.ts": "const k = import.meta.env.VITE_ANTHROPIC_API_KEY;\nconst s = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\nconst ok = import.meta.env.VITE_API_BASE_URL;\n",
  });
  const fs = await checkFrontendExposure(d);
  const names = fs.filter((f) => f.id.startsWith("frontend.public-secret-var.")).map((f) => f.id.split(".").pop()).sort();
  assert.deepEqual(names, ["NEXT_PUBLIC_STRIPE_SECRET_KEY", "VITE_ANTHROPIC_API_KEY"]);
  assert.equal(fs[0].severity, "high");
  assert.equal(fs[0].location.file, "src/client.ts");
});

test("frontend: a real key baked into dist/ is critical and masked; the anon key is not", async () => {
  const d = await repo("bundle", {
    "dist/assets/index-3f9a.js": `var a="${ANTHROPIC}",b="${anonJwt}";fetch(x,{headers:{k:a}});`,
    "src/index.ts": "export {};\n",
  });
  const fs = await checkFrontendExposure(d);
  const hits = fs.filter((f) => f.id.startsWith("frontend.bundle-secret."));
  assert.equal(hits.length, 1, hits.map((h) => h.title).join(" | "));
  assert.equal(hits[0].severity, "critical");
  assert.match(hits[0].id, /anthropic-api-key/);
  assert.ok(!hits[0].detail.includes(ANTHROPIC));
});

test("frontend: monorepo build folders (apps/web/.next/static) are scanned", async () => {
  const d = await repo("mono", { "apps/web/.next/static/chunks/main.js": `const k="${ANTHROPIC}";` });
  assert.ok((await checkFrontendExposure(d)).some((f) => f.id.startsWith("frontend.bundle-secret.") && f.location.file === "apps/web/.next/static/chunks/main.js"));
});

test("frontend: shipped source maps are reported (low)", async () => {
  const d = await repo("maps", { "build/static/js/main.js": "x", "build/static/js/main.js.map": "{}" });
  const f = (await checkFrontendExposure(d)).find((x) => x.id === "frontend.source-maps-in-build");
  assert.ok(f);
  assert.equal(f.severity, "low");
});

test("frontend: a plain server project produces nothing", async () => {
  const d = await repo("server", { "src/index.ts": "const k = process.env.OPENAI_API_KEY;\n", ".env": `OPENAI_API_KEY=${rnd(30)}\n` });
  assert.deepEqual(await checkFrontendExposure(d), []);
});

test("frontend: provider URLs, user names and look-alike words are NOT flagged", async () => {
  const d = await repo("lookalikes", {
    ".env": ["VITE_OPENAI_BASE_URL=https://api.openai.com/v1", "NEXT_PUBLIC_REPLICATE_USER_NAME=me", "NEXT_PUBLIC_NGROK_HOST=abc.ngrok.app", "VITE_OPENAI_MODEL=gpt-x", `VITE_GROQ_API_KEY=${rnd(20)}`].join("\n"),
  });
  const names = (await checkFrontendExposure(d)).map((f) => f.id.split(".").pop());
  assert.deepEqual(names, ["VITE_GROQ_API_KEY"]);
});

// Phase 13 step 1: found when audit-mcp scanned itself, where its own tests
// name VITE_OPENAI_API_KEY on purpose.
test("frontend: a public secret var seen only in test files is medium, not high", async () => {
  const { mkdtemp, mkdir, writeFile, rm } = await import("node:fs/promises");
  const os = await import("node:os");
  const dir = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-fe-tests-"));
  try {
    await mkdir(path.join(dir, "test"));
    await writeFile(path.join(dir, "test", "env.test.ts"), "const k = import.meta.env.VITE_OPENAI_API_KEY;\n");
    await mkdir(path.join(dir, "src"));
    await writeFile(path.join(dir, "src", "app.ts"), "const k = import.meta.env.VITE_ANTHROPIC_API_KEY;\n");
    const { checkFrontendExposure } = await import("../dist/checks/frontendCheck.js");
    const fs = (await checkFrontendExposure(dir)).filter((f) => f.id.startsWith("frontend.public-secret-var."));
    const by = Object.fromEntries(fs.map((f) => [f.id.split(".").pop(), f]));
    assert.equal(by.VITE_OPENAI_API_KEY.severity, "medium");
    assert.equal(by.VITE_ANTHROPIC_API_KEY.severity, "high");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
