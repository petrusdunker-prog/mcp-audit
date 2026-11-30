// Known credential formats, shared by the secret check and the output
// redactor (src/mask.ts) so both always agree on what a secret looks like.

export interface KnownPattern {
  id: string;
  label: string;
  regex: RegExp;
  /** Optional second check on the matched text, for formats where the
   *  shape alone isn't enough (a Supabase JWT is only secret if its role is
   *  service_role; a database URL on localhost is a dev default). The
   *  output redactor ignores this and masks every shape match. */
  validate?: (match: string) => boolean;
  /** Looser shapes (not a provider-prefixed key) are downgraded to
   *  medium inside test files, where fake fixtures are common. */
  loose?: true;
}

/** True when a Google-format key sits inside a Firebase web config
 *  (authDomain, firebaseapp.com, messagingSenderId, ...). Firebase web
 *  API keys are public by design; Security Rules are what protect data. */
export function isFirebaseWebConfig(text: string, index: number): boolean {
  const around = text.slice(Math.max(0, index - 400), index + 400);
  return /authDomain|firebaseapp\.com|firebaseio\.com|firebasedatabase\.app|messagingSenderId|initializeApp\s*\(/.test(around);
}

/** True if a JWT's payload declares role "service_role" (Supabase's
 *  server-side key that bypasses row-level security). The anon key is
 *  meant to be public and is not flagged. */
export function isServiceRoleJwt(token: string): boolean {
  const payload = token.split(".")[1];
  if (!payload) return false;
  try {
    const json = JSON.parse(Buffer.from(payload.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf-8"));
    return json?.role === "service_role";
  } catch {
    return false;
  }
}

const DEV_DB_HOSTS = /^(localhost|127\.0\.0\.1|0\.0\.0\.0|::1|\[::1\]|host\.docker\.internal)(:\d+)?$/i;
const DEV_DB_PASSWORDS = /^(postgres|password|pass|passwd|root|admin|secret|changeme|test|example|mysql|mongo|redis|guest|dev|local)$/i;

/** A database URL with a password that looks real: not a template
 *  (${VAR}, <password>, {{x}}), not a local dev default. */
export function isRealDbUrl(url: string): boolean {
  const m = url.match(/^[a-z+]+:\/\/([^:@/\s]+):([^@/\s]+)@([^/?#\s]+)/i);
  if (!m) return false;
  const [, , password, host] = m;
  if (/[$<>{}]|%\(|\*{3,}|x{4,}/i.test(password)) return false;
  if (/hidden|redact|masked|sample|dummy|fake|placeholder|example|changeme|your[_-]?pass/i.test(password)) return false;
  if (DEV_DB_PASSWORDS.test(password)) return false;
  if (DEV_DB_HOSTS.test(host)) return false;
  return true;
}

// Specific, low-false-positive formats: if one of these matches, it's very
// likely a real credential shape (as opposed to the generic heuristic below,
// which is much noisier). Two of these are tightened beyond the obvious
// prefix match, based on real false positives found scanning a public
// repo (AgentValet/AgentValet) that itself handles/validates/documents
// private keys and tokens:
//  - private-key-block: the original matched just the header text, so any
//    code *constructing* that header (e.g. a template literal wrapping a
//    runtime value) matched with no real key material present. Real key
//    material is a long base64 blob between the markers — require it.
//  - slack-token: the original matched any xox[baprs]- prefix with enough
//    trailing characters, so "xoxb-real-token-here" (a placeholder in a
//    doc comment) matched. Real Slack tokens have a specific
//    digit-digit-random shape; require it. (This exact fix mirrors one
//    AgentValet's own secret-scanner script had already made, with a
//    comment explaining the same false positive.)
export const KNOWN_FORMAT_PATTERNS: KnownPattern[] = [
  { id: "aws-access-key-id", label: "AWS Access Key ID", regex: /AKIA[0-9A-Z]{16}/g },
  { id: "github-token", label: "GitHub token", regex: /gh[pousr]_[A-Za-z0-9]{36,}/g },
  { id: "github-pat-fine-grained", label: "GitHub fine-grained PAT", regex: /github_pat_[A-Za-z0-9_]{70,}/g },
  { id: "slack-token", label: "Slack token", regex: /\bxox[baprs]-\d{9,}-\d{9,}-[A-Za-z0-9]{20,}/g },
  { id: "stripe-live-key", label: "Stripe live secret key", regex: /sk_live_[0-9a-zA-Z]{20,}/g },
  { id: "google-api-key", label: "Google API key", regex: /AIza[0-9A-Za-z\-_]{35}/g },
  {
    id: "private-key-block",
    label: "Private key block",
    regex: /-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\r\n]+[A-Za-z0-9+/=\s]{100,}/g,
  },
  // --- Phase 11: the keys AI-built apps leak most. Each shape is a
  // provider's documented, prefixed format, so false positives stay rare.
  { id: "openai-api-key", label: "OpenAI API key", regex: /\bsk-(proj|svcacct|admin)-[A-Za-z0-9_-]{40,}/g },
  // Legacy OpenAI keys embed "T3BlbkFJ" (base64 of "OpenAI").
  { id: "openai-api-key-legacy", label: "OpenAI API key (legacy)", regex: /\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g },
  { id: "anthropic-api-key", label: "Anthropic API key", regex: /\bsk-ant-(api|admin)\d{2}-[A-Za-z0-9_-]{80,}/g },
  {
    id: "supabase-service-role-jwt",
    label: "Supabase service_role key",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
    validate: isServiceRoleJwt,
  },
  { id: "supabase-secret-key", label: "Supabase secret key", regex: /\bsb_secret_[A-Za-z0-9_-]{20,}/g },
  { id: "stripe-restricted-live-key", label: "Stripe live restricted key", regex: /\brk_live_[0-9a-zA-Z]{20,}/g },
  { id: "huggingface-token", label: "Hugging Face token", regex: /\bhf_[A-Za-z]{34}\b/g },
  { id: "groq-api-key", label: "Groq API key", regex: /\bgsk_[A-Za-z0-9]{52}\b/g },
  { id: "xai-api-key", label: "xAI API key", regex: /\bxai-[A-Za-z0-9]{80}\b/g },
  { id: "replicate-api-token", label: "Replicate API token", regex: /\br8_[A-Za-z0-9]{37}\b/g },
  { id: "npm-token", label: "npm access token", regex: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { id: "sendgrid-api-key", label: "SendGrid API key", regex: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g },
  { id: "google-oauth-client-secret", label: "Google OAuth client secret", regex: /\bGOCSPX-[A-Za-z0-9_-]{28}\b/g },
  {
    id: "slack-webhook",
    label: "Slack incoming webhook URL",
    regex: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{20,}/g,
  },
  {
    id: "discord-webhook",
    label: "Discord webhook URL",
    regex: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{15,}\/[A-Za-z0-9_-]{60,}/g,
  },
  {
    id: "database-url-with-password",
    label: "Database URL with password",
    regex: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s:@/"'`]+:[^\s@/"'`]{4,}@[^\s/"'`?#]+/g,
    validate: isRealDbUrl,
    loose: true,
  },
];

// Applied to the full matched text of a known-format hit — unlike
// PLACEHOLDER_PATTERN below (which only checks the generic heuristic's
// captured value, anchored at the start), this searches anywhere in the
// match, since a placeholder word can appear after a real-looking prefix
// ("ghp_EXAMPLEonlyNotARealToken...", or AWS's own canonical
// "AKIAIOSFODNN7EXAMPLE" — literally AWS's documented example key). Safe to
// check broadly here: a real high-entropy credential matching one of these
// tight formats essentially never coincidentally spells an English word.
export const KNOWN_FORMAT_PLACEHOLDER_PATTERN =
  /example|placeholder|dummy|fake|changeme|change[_-]me|insert|replace|notreal|not[_-]a[_-]real|\byour\b/i;

// Obviously synthetic values: 8+ identical characters (ghp_xxxxxxxx...) or
// an alphabet/number run (AKIAABCDEFGH..., ...12345678...). Random keys
// essentially never contain these.
const SYNTHETIC_RUN = /(.)\1{7,}|abcdefgh|12345678/i;

/** True if a known-format match is a placeholder rather than a credential.
 *  The synthetic-run rule is NOT applied to private-key blocks: real
 *  OpenSSH/DER keys contain long runs of "A" (base64 of zero bytes). */
export function isPlaceholderMatch(p: KnownPattern, value: string): boolean {
  if (KNOWN_FORMAT_PLACEHOLDER_PATTERN.test(value)) return true;
  if (p.id === "private-key-block") return false;
  return SYNTHETIC_RUN.test(value);
}

// Test code in the common languages. Key-shaped values here are usually
// fixtures (ghp_xxxx..., AKIAABCD...), so they're reported at medium as
// "likely fake, verify" instead of critical. Still reported, never hidden.
export const TEST_PATH =
  /(^|\/)(test|tests|__tests__|spec|e2e|__mocks__|fixtures?|__fixtures__|testdata|test-fixtures)\/|(^|\/)src\/test\/|\.(test|spec)\.[cm]?[jt]sx?$|_test\.(go|py|rb)$|(^|\/)test_[^/]*\.py$|(^|\/)conftest\.py$|Tests?\.(java|kt|cs)$/i;
