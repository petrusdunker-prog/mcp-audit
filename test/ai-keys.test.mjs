// Phase 11 step 2: the keys AI-built apps leak most. Every positive is a
// real-shaped fake built at runtime (never committed); every negative is a
// look-alike that real projects contain and must NOT raise a critical.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { checkSecrets } from "../dist/checks/secretCheck.js";

const rnd = (n, chars = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vWxYz") => Array.from({ length: n }, (_, i) => chars[(i * 7 + n) % chars.length]).join("");
const jwt = (payload) =>
  [Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"), Buffer.from(JSON.stringify(payload)).toString("base64url"), rnd(43)].join(".");

const POSITIVES = {
  "openai-api-key": "sk-" + "proj-" + rnd(64),
  "openai-api-key-legacy": "sk-" + rnd(20) + "T3Blbk" + "FJ" + rnd(20),
  "anthropic-api-key": "sk-" + "ant-api03-" + rnd(93) + "AA",
  "supabase-service-role-jwt": jwt({ iss: "supabase", ref: "abcdefghijkl", role: "service_role", iat: 1700000000, exp: 2000000000 }),
  "supabase-secret-key": "sb_" + "secret_" + rnd(32),
  "stripe-restricted-live-key": "rk_" + "live_" + rnd(40),
  "huggingface-token": "hf_" + rnd(34, "aBcDeFgHiJkLmNoPqRsTuVwXyZ"),
  "groq-api-key": "gsk_" + rnd(52),
  "xai-api-key": "xai-" + rnd(80),
  "replicate-api-token": "r8_" + rnd(37),
  "npm-token": "npm_" + rnd(36),
  "sendgrid-api-key": "SG." + rnd(22) + "." + rnd(43),
  "google-oauth-client-secret": "GOCSPX-" + rnd(28),
  "slack-webhook": "https://hooks.slack.com/services/T" + "0ABCDEF12/B0ABCDEF34/" + rnd(24),
  "discord-webhook": "https://discord.com/api/webhooks/" + "918273645501928374/" + rnd(68),
  "database-url-with-password": "postgres" + "ql://app_user:" + rnd(20) + "@db.prod-cluster.acme-corp.net:5432/app",
};

const NEGATIVES = [
  ["Supabase anon key (public by design)", jwt({ iss: "supabase", ref: "abcdefghijkl", role: "anon", iat: 1700000000, exp: 2000000000 })],
  ["localhost database URL", "postgresql://app:" + rnd(16) + "@localhost:5432/app"],
  ["docker default password", "postgres://postgres:postgres@db.internal.net:5432/app"],
  ["templated password", "postgres://app:${DB_PASSWORD}@db.prod.net:5432/app"],
  ["angle-bracket placeholder", "mongodb+srv://user:<password>@cluster0.mongodb.net/test"],
  ["placeholder OpenAI key", "sk-proj-your-key-here-" + "x".repeat(40)],
  ["prefix only", "sk-ant-api03-"],
];

async function scan(content) {
  const dir = await mkdtemp(path.join(tmpdir(), "mcp-audit-aikeys-"));
  try {
    await writeFile(path.join(dir, "config.ts"), content);
    return await checkSecrets(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

for (const [id, value] of Object.entries(POSITIVES)) {
  test(`ai-keys: ${id} is flagged critical`, async () => {
    const fs = await scan(`export const v = "${value}";\n`);
    const hit = fs.find((f) => f.id.startsWith(`secret.known.${id}.`));
    assert.ok(hit, `expected secret.known.${id}, got: ${fs.map((f) => f.id).join(", ")}`);
    assert.equal(hit.severity, "critical");
    assert.ok(!hit.detail.includes(value), "the value must be masked");
  });
}

for (const [label, value] of NEGATIVES) {
  test(`ai-keys: NOT critical -> ${label}`, async () => {
    const fs = await scan(`export const v = "${value}";\n`);
    const crit = fs.filter((f) => f.severity === "critical");
    assert.equal(crit.length, 0, `false alarm: ${crit.map((f) => f.title).join(", ")}`);
  });
}

test("ai-keys: obviously fake DB passwords (hidden/redacted/...) are not critical", async () => {
  const fs = await scan(`const a = "mongodb://user:hidden-password@mongo.dev/db";\nconst b = "postgres://u:redacted123@db.acme-corp.net/x";\n`);
  assert.equal(fs.filter((f) => f.severity === "critical").length, 0);
});

test("ai-keys: key-shaped values in test files are medium (likely fixtures), still reported", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "mcp-audit-aikeys-t-"));
  try {
    await writeFile(path.join(dir, "thing.test.ts"), `const u = "${POSITIVES["database-url-with-password"]}";\nconst k = "${POSITIVES["anthropic-api-key"]}";\n`);
    const fs = await checkSecrets(dir);
    assert.equal(fs.find((f) => f.id.startsWith("secret.known.database-url-with-password.")).severity, "medium");
    const k = fs.find((f) => f.id.startsWith("secret.known.anthropic-api-key."));
    assert.equal(k.severity, "medium");
    assert.match(k.title, /likely a fake, verify/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("ai-keys: a Google key inside a Firebase web config is low (public by design), a bare one stays critical", async () => {
  const g = "AIza" + rnd(35);
  const fb = await scan(`const firebaseConfig = {\n  apiKey: "${g}",\n  authDomain: "my-app.firebaseapp.com",\n  projectId: "my-app",\n};\n`);
  const low = fb.find((f) => f.id.startsWith("secret.firebase-web-key."));
  assert.ok(low && low.severity === "low", fb.map((f) => f.id).join(", "));
  assert.match(low.detail, /test mode/);
  assert.equal(fb.filter((f) => f.severity === "critical").length, 0);
  const bare = await scan(`const MAPS_KEY = "${g}";\n`);
  assert.ok(bare.some((f) => f.id.startsWith("secret.known.google-api-key.") && f.severity === "critical"));
});
