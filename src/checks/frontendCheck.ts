import { readFile, stat } from "node:fs/promises";
import { createHash } from "node:crypto";
import path from "node:path";
import type { Finding } from "../types.js";
import { walkRepo, walkLimitFindings, defaultLimits } from "../fileWalk.js";
import { toRelPosix } from "../relPath.js";
import { lineOf } from "../lineOf.js";
import { maskSecret } from "../mask.js";
import { KNOWN_FORMAT_PATTERNS, isPlaceholderMatch, isFirebaseWebConfig, TEST_PATH } from "../secretPatterns.js";

// Frameworks inline any variable with one of these prefixes into the code
// sent to the browser. Longest first so NEXT_PUBLIC_ wins over PUBLIC_.
const PUBLIC_VAR = /\b(NEXT_PUBLIC_|NUXT_PUBLIC_|EXPO_PUBLIC_|REACT_APP_|VUE_APP_|STORYBOOK_|GATSBY_|VITE_|PUBLIC_)([A-Z0-9_]+)\b/g;

// A public variable is a problem when its name says it's secret, or names a
// provider whose keys are always secret. Publishable/anon keys (Supabase
// anon, Stripe publishable, Firebase API key, Mapbox pk) are public by
// design and don't match.
const SECRET_NAME = /(SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD|PASSWD|_PAT$|AUTH_TOKEN|REFRESH_TOKEN|BOT_TOKEN|DATABASE_URL|DB_URL|CONNECTION_STRING|SIGNING_KEY|WEBHOOK_SECRET)/;
// Provider names, matched as whole "_"-separated words (so NGROK_HOST is
// not "GROK"), and only together with a credential word: OPENAI_BASE_URL or
// REPLICATE_USER_NAME are not keys.
const SECRET_PROVIDERS = new Set([
  "OPENAI", "ANTHROPIC", "CLAUDE", "GROQ", "XAI", "GROK", "REPLICATE", "HUGGINGFACE", "HUGGING", "HF",
  "MISTRAL", "COHERE", "GEMINI", "PERPLEXITY", "DEEPSEEK", "TOGETHER", "FIREWORKS", "ELEVENLABS",
  "SENDGRID", "RESEND", "MAILGUN", "TWILIO", "GITHUB", "AWS", "OPENROUTER",
]);
const CREDENTIAL_WORDS = new Set(["KEY", "APIKEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "CREDENTIALS"]);
const NOT_A_CREDENTIAL = new Set(["URL", "URI", "HOST", "BASE", "ENDPOINT", "NAME", "USER", "USERNAME", "MODEL", "ID", "REGION", "VERSION", "ORG", "ORGANIZATION", "PROJECT"]);

function isProviderKey(rest: string): boolean {
  const words = rest.split("_").filter(Boolean);
  if (!words.some((w) => SECRET_PROVIDERS.has(w))) return false;
  const last = words[words.length - 1];
  if (NOT_A_CREDENTIAL.has(last)) return false;
  return words.some((w) => CREDENTIAL_WORDS.has(w));
}

const ENV_FILE = /^\.env(\..+)?$/;
const CODE_EXT = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro"]);

// Build output: whatever is in here is what visitors download.
const BUILD_DIRS = ["dist", "build", "out", ".next/static", ".output/public", "www", "public/build"];
const BUNDLE_EXT = new Set([".js", ".mjs", ".cjs", ".html", ".map", ".json", ".css"]);

interface Exposure {
  files: Set<string>;
  firstFile: string;
  line?: number;
  why: string;
}

function exposedReason(name: string, rest: string): string | undefined {
  if (SECRET_NAME.test(rest)) return "its name says it is secret";
  if (isProviderKey(rest)) return "it is a key for a provider whose keys must stay on a server";
  return undefined;
}

/**
 * Secrets in browser-exposed environment variables. Looks at .env files
 * (NAME=value) and at code that reads them (import.meta.env.X /
 * process.env.X), so a .env.example that tells users to put their OpenAI
 * key in VITE_OPENAI_API_KEY is caught even with no real value present.
 */
async function checkPublicEnvVars(repoPath: string): Promise<Finding[]> {
  const walk = await walkRepo(repoPath, (n) => ENV_FILE.test(n) || CODE_EXT.has(path.extname(n)));
  const exposures = new Map<string, Exposure>();

  for (const file of walk.files) {
    let text: string;
    try {
      text = await readFile(file, "utf-8");
    } catch {
      continue;
    }
    const rel = toRelPosix(repoPath, file);
    const isEnv = ENV_FILE.test(path.basename(file));
    for (const m of text.matchAll(new RegExp(PUBLIC_VAR.source, "g"))) {
      const name = m[0];
      if (isEnv) {
        // Only an assignment counts in a .env file, not a comment mention.
        const lineStart = text.lastIndexOf("\n", m.index) + 1;
        const line = text.slice(lineStart, text.indexOf("\n", m.index) === -1 ? undefined : text.indexOf("\n", m.index));
        if (!new RegExp(`^\\s*(export\\s+)?${name}\\s*=`).test(line)) continue;
      } else {
        const before = text.slice(Math.max(0, m.index - 20), m.index);
        if (!/(env\.|env\[\s*['"`])$/.test(before)) continue;
      }
      const why = exposedReason(name, m[2]);
      if (!why) continue;
      const e = exposures.get(name);
      if (e) e.files.add(rel);
      else exposures.set(name, { files: new Set([rel]), firstFile: rel, line: lineOf(text, m.index), why });
    }
  }

  return [...exposures.entries()].map(([name, e]) => {
    const files = [...e.files];
    // Only seen in tests (a test that checks this very rule, say): still
    // worth a look, but not a shipped exposure.
    const onlyTests = files.every((f) => TEST_PATH.test(f));
    return {
      id: `frontend.public-secret-var.${name}`,
      severity: onlyTests ? ("medium" as const) : ("high" as const),
      ...(onlyTests ? { confidence: "low" as const } : {}),
      title: `${name} has a browser-public prefix, but ${e.why}${onlyTests ? " (only in test files)" : ""}`,
      detail: `The ${name.match(PUBLIC_VAR_PREFIX)?.[0] ?? "public"} prefix tells the framework this value is safe to make public: it gets built into browser JavaScript wherever client code uses it, where any visitor can read it. Found in: ${files.slice(0, 5).join(", ")}${files.length > 5 ? ", ..." : ""}. Move the call that needs this key to a server route or edge function, keep the key in a variable WITHOUT the public prefix, and rotate it if it was ever deployed.`,
      location: { file: e.firstFile, line: e.line },
    };
  });
}

const PUBLIC_VAR_PREFIX = /^(NEXT_PUBLIC_|NUXT_PUBLIC_|EXPO_PUBLIC_|REACT_APP_|VUE_APP_|STORYBOOK_|GATSBY_|VITE_|PUBLIC_)/;

/** Build output folders present at the top level, or one level down in a
 *  monorepo (apps/web/dist, packages/site/build). */
async function findBuildDirs(repoPath: string): Promise<string[]> {
  const found: string[] = [];
  const bases = [repoPath];
  for (const group of ["apps", "packages", "web", "frontend", "client"]) bases.push(path.join(repoPath, group));
  const { readdir } = await import("node:fs/promises");
  const expanded: string[] = [repoPath];
  for (const b of bases.slice(1)) {
    try {
      for (const e of await readdir(b, { withFileTypes: true })) if (e.isDirectory()) expanded.push(path.join(b, e.name));
      expanded.push(b);
    } catch {
      /* no such group */
    }
  }
  for (const base of expanded) {
    for (const d of BUILD_DIRS) {
      const full = path.join(base, d);
      try {
        if ((await stat(full)).isDirectory()) found.push(full);
      } catch {
        /* absent */
      }
    }
  }
  return [...new Set(found)];
}

/**
 * Known-format secrets inside built output, and shipped source maps. These
 * folders are skipped by the normal source scan, which is exactly why a key
 * baked into a bundle used to go unseen.
 */
async function checkBuildOutput(repoPath: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const dirs = await findBuildDirs(repoPath);
  const maps: string[] = [];
  // Bundles are often bigger than the 1 MB source-file limit.
  const limits = { ...defaultLimits(), maxFileBytes: Math.max(defaultLimits().maxFileBytes, 10_000_000) };

  for (const dir of dirs) {
    const walk = await walkRepo(dir, (n) => BUNDLE_EXT.has(path.extname(n)), limits, new Set(["node_modules", ".git"]));
    findings.push(...walkLimitFindings("frontend", `Build output scan (${toRelPosix(repoPath, dir)})`, repoPath, walk));
    for (const file of walk.files) {
      const rel = toRelPosix(repoPath, file);
      if (file.endsWith(".map")) maps.push(rel);
      let text: string;
      try {
        text = await readFile(file, "utf-8");
      } catch {
        continue;
      }
      for (const p of KNOWN_FORMAT_PATTERNS) {
        for (const m of text.matchAll(new RegExp(p.regex.source, p.regex.flags))) {
          if (isPlaceholderMatch(p, m[0])) continue;
          if (p.validate && !p.validate(m[0])) continue;
          // A Firebase web key in a bundle is expected, not a leak.
          if (p.id === "google-api-key" && isFirebaseWebConfig(text, m.index!)) continue;
          const hash = createHash("sha1").update(m[0]).digest("hex").slice(0, 10);
          findings.push({
            id: `frontend.bundle-secret.${p.id}.${rel}.${hash}`,
            severity: "critical",
            title: `${p.label} is inside built website code: ${rel}`,
            detail: `Build output is downloaded by every visitor, so this key (${maskSecret(m[0])}) is public once deployed. Rotate it now, move the code that uses it to a server, and rebuild.`,
            location: { file: rel, line: lineOf(text, m.index) },
          });
        }
      }
    }
  }

  if (maps.length > 0) {
    findings.push({
      id: "frontend.source-maps-in-build",
      severity: "low",
      title: `${maps.length} source map file(s) in build output`,
      detail: `Source maps (${maps.slice(0, 3).join(", ")}${maps.length > 3 ? ", ..." : ""}) let anyone rebuild your original source, comments and internal URLs included, if they are deployed. Fine for local builds; turn them off or keep them private for production.`,
      location: { file: maps[0] },
    });
  }
  return findings;
}

export async function checkFrontendExposure(repoPath: string): Promise<Finding[]> {
  const [vars, build] = await Promise.all([checkPublicEnvVars(repoPath), checkBuildOutput(repoPath)]);
  return [...vars, ...build];
}
