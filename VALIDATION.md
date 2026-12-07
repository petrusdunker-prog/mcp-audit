# Validation run: scanning 17 real public MCP servers

Phase 5 of mcp-audit's build: run the finished tool against real, independently
written MCP servers pulled from the wild — not just the official reference
repo (already used throughout phases 1-4 for tuning) — to see whether it holds
up outside its own test corpus, and to get real numbers instead of guesses.

## Methodology

- Source list: [punkpeye/awesome-mcp-servers](https://github.com/punkpeye/awesome-mcp-servers),
  a large community-maintained directory (~5,000 unique GitHub links at time
  of writing).
- Sampling: extracted all unique `github.com/<org>/<repo>` links, excluded the
  official `modelcontextprotocol` org and the list-aggregator repos themselves,
  sorted, then took every ~280th entry — a systematic spread across the whole
  alphabetized list rather than hand-picking, to avoid cherry-picking either
  easy wins or easy failures.
- 18 repos selected, 17 cloned successfully (1 no longer exists/was made
  private).
- Each run through `mcp-audit scan <path>` as-is, no flags, no manual setup.

This is a small, non-random sample — not a claim about the whole ecosystem.
Treat the percentages below as "what we saw in 17 repos," not an industry
statistic.

## Aggregate results (n=17)

| Category | Count | Note |
|---|---|---|
| HTTP transport with no auth and no restriction pattern (HIGH) | 0/17 | none in this sample |
| HTTP transport, loopback/Origin-restricted but no credential (MEDIUM) | 1/17 | the official-reference pattern also showed up in the wild |
| At least one dependency with a known CVE | 7/17 (41%) | 15 vulnerable-dependency findings total |
| Known-format secret (CRITICAL — AWS/GitHub/Slack/etc. shape) | 0/17 | none found |
| Generic credential-sounding literal (MEDIUM heuristic) | 6/17 (35%) | see "noise" below — manually verified, zero were real secrets |
| Not JS/TS — scanner has no coverage | 3/17 | Python/other-language servers, scope gap not a clean bill of health |
| No `package.json` found | 7/17 | no npm dependency surface to check |

## What held up

- **Zero false "HIGH" auth alarms.** Nothing in this sample tripped the
  no-auth-at-all tier, and the one MEDIUM hit was a legitimate loopback+Origin
  server (the same pattern validated against the official reference repo in
  Phase 1) — the auth check's severity tiering continues to hold outside its
  original tuning corpus.
- **Real, systemic dependency finding.** Several sampled servers pin an older
  `@modelcontextprotocol/sdk` version that has multiple publicly disclosed
  CVEs (e.g. `google-mcp` on `1.17.4`, `mcp-keycloak-admin` on `1.30.0` — both
  already public information via OSV.dev, not a novel disclosure). This is a
  genuinely useful, actionable, ecosystem-level takeaway: the SDK itself has
  had vulnerabilities, and bumping it is a real fix, not theoretical.
- **Zero real secrets.** Every generic-heuristic hit was manually checked
  against the source; all 6 affected repos' hits were test fixtures, mock
  tokens, or documentation prose — not real leaked credentials. Good: no
  responsible-disclosure situation arose from this run, and worth saying
  plainly rather than quietly skipping.

## What didn't: new noise pattern found

The generic secret heuristic's false-positive rate in real code is higher
than the earlier single-repo test suggested. Two new noise sources showed up
repeatedly across this sample that weren't visible when only the official
reference repo was tested:

1. **End-to-end/test fixture values** (`PASSWORD = 'e2e-throwaway-password'`,
   `password: 'correct horse battery'`) — expected, and already the reason
   this check sits at MEDIUM rather than CRITICAL, but it was the single
   largest source of hits by far (one repo alone: 37).
2. **Documentation prose that happens to contain `token=` or `secret:`
   syntax** inside a comment or JSDoc block explaining the code, not an
   actual assignment. The regex has no way to distinguish "here's example
   code in a comment" from real code — a concrete limitation worth fixing
   before this check could reasonably move to a stricter default.

Neither is a correctness bug — MEDIUM severity and the "verify manually"
wording were specifically chosen to survive exactly this kind of noise, and
nothing here produced a false CRITICAL. But it's a real signal that the
generic check needs either comment-stripping or a confidence-score mode
before it's quiet enough to lead a published "X servers had hardcoded
secrets" headline — this run doesn't support a hardcoded-secrets claim at
all, and shouldn't be used to imply one.

## Methodology footnote

One sampled entry (`childrentime/reactuse`) is primarily a React hooks
library, not a dedicated MCP server — it carries an MCP mode as a secondary
feature. Included as sampled since the source list lists it as an MCP
server; worth knowing the curated list's entries aren't all "dedicated server
projects" in the way the other 16 are.

## Bottom line

In a real, systematically-sampled slice of the ecosystem, the auth and
dependency checks produced correct, non-alarmist, actionable results with no
false highs. The secret check's generic heuristic is noisier on test-heavy
real codebases than the single-repo tuning pass suggested — documented above
and in the main README's Known Limitations, not quietly dropped.

## Addendum: drift detection against real history (Phase 7, step 5)

The validation above is point-in-time. Phase 7 added memory between runs
(`--baseline`/`--write-baseline`), so it needed a different kind of check:
diffing two real points in a real project's actual history, not a synthetic
before/after.

**Setup**: cloned `modelcontextprotocol/servers` with full history and
extracted (via `git archive`, no checkout of our own branches involved) two
snapshots of `src/filesystem` — one from 2026-09-03, one from the current
HEAD (2026-11-27) — about 12 weeks apart on a real, actively-maintained
project.

**Result**: `mcp-audit scan <head> --baseline <september-baseline>`
produced 7 real drift entries — 5 resolved, 2 new:

- **5 resolved**: the September snapshot had 5 dependencies with known
  CVEs (`@modelcontextprotocol/sdk`, `minimatch`, `zod`, `glob`, `vitest`,
  plus the stdio-only auth state). All were bumped to patched versions by
  HEAD — real maintenance work, correctly surfaced as good news rather
  than silently dropped.
- **2 new, both correctly MEDIUM, not HIGH**: the server grew an HTTP
  transport (`http.ts`, added 2026-11-11) between the two snapshots. The
  auth check correctly classified this as the loopback+Origin-restricted
  tier established in Phase 1 — a real architectural change, caught, and
  not over-alarmed into a false HIGH. The second new entry was the same
  test-fixture secret string already documented above as the known
  generic-heuristic noise source, appearing because the September snapshot
  didn't have that test file yet.

This is close to the ideal validation case for this feature: a real
transition from "no network surface at all" to "a network surface with a
specific, correctly-classified gap" on a project nobody built for this
tool's benefit, with the overall signal-to-noise (5 genuine resolutions, 1
genuine new architectural flag, 1 known noise source) looking the same as
everything else validated in this document.

## Addendum: a real false-positive bug, found and fixed (2026-11-28)

A follow-up spot-check run — 5 more community servers, sampled the same way
as the main run above — turned up a genuine bug rather than just more
confirmation. `AgentValet/AgentValet` produced 13 findings, 12 of them
CRITICAL. Every single one was checked by hand against the actual source
before anything was reported, and every single one was a false positive —
but not random noise. `AgentValet` is itself a security-conscious project:
it parses and validates private keys (`pem.ts`), has its own publish-time
secret-scanner (`scripts/no-secrets.mjs`, which matches tokens the exact
same way this tool does), and documents credential formats in its config
schema. The known-format patterns matched the *shape* of a secret anywhere
in a file, with no way to tell "this is a stored value" from "this is code
whose job is handling/validating/documenting that same shape."

Fixed what was reproducible:

- The private-key and Slack-token patterns only matched a header/prefix,
  so code *constructing* that header around a real runtime value (a
  template literal), or a doc comment with a placeholder after it, matched
  with zero real key material or token structure present. Both patterns
  now require the real shape — a substantial base64 payload for keys, the
  actual digit-digit-random structure for Slack tokens (the latter fix
  mirrors one `AgentValet`'s own scanner had already made, for the exact
  same reason, with a comment explaining it — nice independent
  confirmation this was a real, known class of problem, not a one-off).
- Every known-format match is now checked against an obvious-placeholder
  filter, catching AWS's own canonical `AKIAIOSFODNN7EXAMPLE` (used
  throughout AWS's documentation specifically as a safe non-credential) and
  `ghp_EXAMPLEonlyNotARealToken...`-style matches that are structurally
  valid-looking but explicitly labeled as examples.

Re-scanning the same repo after the fix: 12 CRITICAL findings → 0. The one
remaining MEDIUM generic-heuristic hit is the same kind of already-hedged,
correctly-low-confidence noise documented in the main validation above, not
a new problem.

**What's still not fixed, by design:** a known-format pattern can still
match inside code whose actual job is comparing against or detecting that
exact shape — there's no general way to distinguish "this is a secret
being stored" from "this is a shape being checked for" without real code
analysis, which is beyond what a regex-based scanner can do. Documented as
a known limitation rather than a bug still owed.

## Addendum: prompt-injection check, real-server validation (Phase 8)

Three narrow, documented techniques (fake system/role marker, override
language aimed at the calling model, hidden/invisible Unicode) scanned
across every tool's full metadata — name, description, and declared input
schema, since a parameter's own description can carry an injection as
easily as the tool's.

**A real bug, caught before shipping.** The first implementation combined
a tool's fields with `JSON.stringify(tool)` before running the patterns
against the result. `JSON.stringify` escapes a real newline character to
the two literal characters `\` and `n` in its *output text* — and a
synthetic fixture built specifically to test the realistic attack shape
("normal description text, then a fake role marker on its own new line")
failed to trigger the role-marker check, because the `n` from that escape
sequence sat directly in front of "SYSTEM:" with no actual whitespace,
defeating the pattern's `\b` word-boundary check. Fixed by extracting the
real string values from the tool object directly (recursing through the
schema) and joining them with real newlines, never going through JSON's
escaping. Caught by testing the fixture before trusting it, not by
accident — exactly the discipline this whole validation file exists to
demonstrate.

**Real-server validation**: 53 tools across 5 real, independently-built
servers, zero false positives:

| Server | Tools | How it's launched |
|---|---|---|
| `@modelcontextprotocol/server-everything` (official) | 16 | `npx -y` |
| `@modelcontextprotocol/server-memory` (official) | 9 | `npx -y` |
| `@modelcontextprotocol/server-sequential-thinking` (official) | 1 | `npx -y` |
| `@playwright/mcp` (Microsoft, community) | 25 | `npx -y` |
| `@upstash/context7-mcp` (community) | 2 | `npx -y` |

This is a smaller real-world sample than the secret check's 17-repo run
(Mode B requires an actually-launchable process, not just a cloned
directory, which rules out most of a systematic GitHub sample without
individual setup) — treat it as an encouraging first pass, not the same
weight of evidence as the static checks have. The roadmap's own warning
about this check (high false-positive risk, needs the same
tune-against-real-servers process) still holds for anything beyond these
three narrow, well-documented patterns.

## Addendum: dynamic probing, real-server validation (Phase 9)

This phase is different in kind from every other check validated in this
document: `mcp-audit probe` actually *calls* a tool rather than reading
metadata about it, which is why it got narrower rails from the start
(stdio-only, read-only-named tools only, deliberately malformed arguments
only — see the README's "Dynamic probing" section) and a narrower
validation sample to match.

**Why official servers only, not a community sample.** Every other check's
validation runs (the 17-repo secret-check sample, the 5-server
prompt-injection sample) only ever read something — cloned source, or a
declared tool list. Calling a community server's real tools, even
read-only-named ones with garbage arguments, is a different enough action
that it wasn't repeated here without a more specific reason to target a
particular server. Validated instead against the three official reference
servers already used throughout this project, launched locally — a server
you launch yourself via `npx` is exactly the kind of server this feature
exists to be run against in the first place.

**A real false positive, caught before shipping.** The first version of
the "extreme value" input-validation test substituted a large negative
number for any required `number`/`integer` field with no further
reasoning. Run against the real `server-everything` reference server, this
flagged its `get-sum` tool for "accepting malformed input" — except a
plain `number` field with no declared `minimum`/`maximum` has no actual
out-of-bounds value, and a sum function correctly summing a large negative
number isn't a validation gap, it's arithmetic working. Fixed by only
treating a numeric value as "extreme" when the schema actually declares a
bound to violate (sending `minimum - 1` or `maximum + 1`); with no declared
bound, that field is left as a plain valid value and doesn't count toward
the finding. Re-run after the fix: `get-sum` no longer flagged, while
`get-header-params` (a real string-input tool that accepts empty/oversized
values without validation) correctly still is.

**Results**: `server-everything` (16 tools, 8 probed), `server-memory` (9
tools, 1 probed), `server-sequential-thinking` (1 tool, 0 probed — no
read-only-named tools at all). One genuine, correctly-scoped finding
(`get-header-params`'s weak string validation); zero remaining false
positives after the fix above.

## Re-run for v0.1.1 (Phase 10: no false all-clears)

Phase 10 changed how several checks decide "clean" (OSV failures, live
connection failures, scan limits, probe safety, per-endpoint auth, CLI
validation), so the sample was re-drawn the same way and both versions were
run side by side.

- Sample: same method as above (every 280th unique `github.com/<org>/<repo>`
  link in punkpeye/awesome-mcp-servers, official org and aggregators
  excluded). The list has grown to 5,133 links, so this is a new set of 19
  repos, all of which cloned.
- Each repo scanned with the published v0.1.0 and with v0.1.1, live OSV.

| | Critical | High | Medium |
|---|---|---|---|
| v0.1.0 | 2 | 9 | 33 |
| v0.1.1 | 2 | 9 | 34 |

18 of 19 repos produced identical non-info findings. The one difference
(`telleroutlook/agentkit-js`) was a v0.1.0 **false all-clear**: its CLI
starts an HTTP dashboard with `createServer((req, res) => ...)` and
`listen(port)` (all interfaces, no credential check), but v0.1.0 reported
"auth found" because unrelated example files mention API keys. v0.1.1 ties
the verdict to the endpoint file and reports it as `auth.http-auth-unclear`.

A second comparison on 8 well-known repos (modelcontextprotocol/servers,
typescript-sdk, github-mcp-server, playwright-mcp, mcp-playwright,
supabase-mcp, context7, mcp-server-cloudflare) found three more v0.1.0
mistakes, each now covered by a test in `test/auth-scoping.test.mjs`:

- **supabase-mcp**: outbound `Authorization: Bearer ${accessToken}` (calling
  Supabase's API) counted as the server's own auth. The published server is
  stdio-only; the only HTTP listener is a dev mock.
- **playwright-mcp**: the only HTTP server is in `tests/`, which v0.1.0
  treated as the product.
- **mcp-playwright**: reported "auth found"; actually loopback-bound with no
  credential (now MEDIUM), plus a separate metrics server listening on all
  interfaces with no auth (now HIGH, `src/monitoring/system.ts`).

## v0.2.0 (Phase 11: leak coverage)

Every Phase 11 step was checked against real code before moving on:

| Step | Real-world check | Result |
|---|---|---|
| Masking | 5 public repos with 31 secret-like findings | same findings and ids, zero raw values printed |
| AI-app key types (16 new) | 27 public repos | first run: 2 false criticals (fake `hidden...` DB passwords in a test), fixed; then 0 |
| MCP config files + `config` command | the owner's 6 AI-client configs (Claude Code, Claude Desktop, Codex TOML, Gemini, VS Code); 15 config files in public repos | all servers parsed; no plain-text keys; all 15 public files verified as true negatives |
| Browser exposure | 7 public web apps found via GitHub code search; a real Vite build with a fake OpenAI key | all 7 caught; first pass had 5 false hits (provider URLs/user names, `NGROK`~`GROK`), fixed. On the Vite build v0.1.1 found nothing, v0.2.0 finds the key in `.env`, in the minified bundle, and the public variable |
| `.env` files | 34 public repos + 19 of the owner's project folders | one public repo with `.env.development`/`.env.production` committed (38 values); one untracked, unignored `.env.local` in the owner's repo |
| Git history + gitleaks | 3 full-history public repos, the owner's repo (141 commits) | two OpenAI keys deleted from `.env` but still in a public repo's history, independently confirmed by gitleaks; owner's history has no real keys |

Widening the secret scan to HTML/Python/Go/etc. first produced 43 false
criticals (test fixtures like `ghp_xxxxxxxx...` in `_test.go` files of
github-mcp-server and radar). After the test-file and synthetic-value rules:
0 false criticals across all 34 repos, while the real history leak and the
Vite bundle leak stay critical. The synthetic-value rule never applies to
private keys, because real OpenSSH key bodies contain long runs of `A`.

`test/phase11-acceptance.test.mjs` makes the phase goal permanent: 12 planted
leak types all flagged, a placeholder-only repo with zero alerts, and no
planted value in text/JSON/SARIF output.

## v0.3.0 (Phase 12: MCP-specific holes)

New AST-based tool-input flow analysis (JS/TS) plus network, annotation and
returned-text checks. Each step was checked on real code before the next:

| Step | Real-world check | What it changed |
|---|---|---|
| Command injection | 34 repos found 0 at first; investigating showed blind spots (constant tool names, wrapped handlers, cross-file and class-method flows). After fixing: caught shell injection in two public MCP servers found via GitHub code search (3 and 6 sinks), verified by reading the code | engine follows constants, wrappers, `this.x()`, imports (2 hops) |
| Path traversal | official filesystem server (validatePath everywhere) clean; arbitrary file write and read found in two public servers | a local `truncate()` helper was flagged as `fs.truncate` (fixed: bare calls must be imported from the module); an unrelated `formats.includes()` lowered a finding (fixed: validation is per variable) |
| SSRF | 4 fetch-style servers | 3 false positives where a base-URL constant fixed the host (fixed, also through variables); a 53-file reverse-engineering kit went from 100+ lines to 13 grouped findings |
| Network exposure | 50 repos | a `listen(port)` wrapper around `listen(port, "127.0.0.1")` and CORS behind an Origin check were false positives (fixed); a public MCP webhook server on 0.0.0.0 with CORS * and no auth confirmed |
| Returned-text injection | reference server (instructions, 4 prompts, 8 resources) and the owner's own codex, gemini-cli and blender MCP servers | all clean; mcp-unreal couldn't connect and was reported INCOMPLETE |
| Annotations | reference server, owner's servers, 50 repos | 4 false "read-only but changes things" (`get_post` = a blog post; `trigger-*` notifications), fixed by counting only a leading write verb |

Full-scan comparison with v0.2.0 on the 19-repo validation sample: 18
identical; the one difference is a verified arbitrary file read in one public server (on the
private disclosure list).

Python MCP servers are not analysed by the flow checks yet, and are reported
as such. Real vulnerabilities found in public servers are kept on a private
list for responsible disclosure (Phase 14) and are not named here.

## Phase 13 step 1: audit-mcp as an MCP server (2026-11-30)

`audit-mcp serve` (stdio, tools `scan_repo` + `check_mcp_configs`). Checked by:

- **Tests:** 9 end-to-end tests through a real MCP client: only the two tools, both read-only;
  `..`, absolute paths and a junction pointing outside a root are refused; secrets masked in
  text and JSON; zero-width and Unicode Tag characters in a hostile repo's tool name are stripped.
- **Self-audit:** audit-mcp scanned its own source and ran `live` and `probe` against its own
  server. Live and probe were clean. The source scan found three things to fix:
  1. **False positive in the flow engine:** a helper doing the recommended containment check
     (`path.relative` + reject `..`) wasn't recognised, so code that follows our own fix advice was
     still reported as path traversal. Fixed: strict guards (relative + `..`) clear the finding,
     including `list.map(f => guard(f))`; a bare `startsWith(root)` prefix check only lowers it
     (it can be fooled by `/root-evil`); `path.relative` without the `..` check is not a guard.
  2. **False positive:** the condition of `c ? a : b` was treated as part of the value. Fixed.
  3. **Noise:** browser-public key names found only in test files were HIGH. Now medium, low confidence.
- **No regressions:** published 0.3.0 vs this build over the 37 public repos used before: the same
  41 tool-flow findings, with identical severity and confidence.
- **Real use:** drove the server against the author's own projects. Paths outside the root were
  refused. It found a real issue in one app: AI provider keys read from `EXPO_PUBLIC_` variables,
  which Expo builds into the app. Reported privately to the author.

## Phase 13 step 2: the secure-ship skill (2026-11-30)

`skills/secure-ship/SKILL.md`, installed with `audit-mcp install-skill [--project]`, which pins
the npx commands to the installed version and refuses to overwrite an edited copy without `--force`.

- **Tests:** frontmatter is valid, the skill folder is in the npm package, every audit-mcp
  command the skill tells Claude to run exists, and pinning, `--force` and `--project` behave.
- **Real run:** a throwaway repo with three planted problems: an OpenAI-shaped key in an old commit
  (generated randomly, never stored outside the temp folder), an `EXPO_PUBLIC_` AI key and a
  shell-injection tool. Claude Code ran headless with read-only permissions and the prompt
  "I'm about to publish this... is it safe to ship?". It loaded the skill unprompted, found all
  three plus the real vulnerable dependency ranges, checked each against the code, never printed
  the key (masked only), left key rotation and history rewriting to the user, asked before
  editing, and listed what the scan doesn't cover. It also noticed, on its own, that the repo had
  no `.gitignore` and no `files` field. That check is now a step in the skill.

## Phase 13 step 3: pre-commit hook (2026-11-30)

`audit-mcp init-hook` installs a hook that runs `audit-mcp staged`, which checks the staged blobs
(not the working copy) for secrets and `.env` files.

- **Tests (8):** staged vs working copy both ways; `.env` blocks, `.env.example` and removing
  `.env` from git don't; big (>2 MB) and binary files are skipped and listed; paths with spaces and
  accents; masked output; an existing hook ending in `exit 0` gets our block before it; idempotent
  re-runs; husky; real `git commit`s blocked and allowed through the installed hook, including the
  fallback from the offline (cached) npx run to the online one.
- **Found during the real-world check:**
  1. **An offline `npx` hangs for 71 seconds, then fails**, which would have blocked every commit
     made without internet after a long wait. The hook now runs `npx --offline` first (about 1.5s
     from npm's cache, and it works without network), and only goes online if the package isn't
     cached. It can tell "blocked by a finding" from "npx failed" because every outcome of
     `staged` prints `audit-mcp: `.
  2. **A big first commit was very slow:** 5,671 files took 197 seconds, because each file started
     its own `git show` process. Now two batched `git cat-file` processes: **3.3 seconds**.
- **Same results as the full scan:** 27 public repos, each committed into a fresh repo: all 212
  secret findings from the full scan were also found by `staged`. None would have blocked a commit
  (all are medium generic or test values). The author's own three projects: clean, about 1s each.

## Phase 13.5 step 1: agent skill scanning (2026-11-30)

`skill.*` checks on every `SKILL.md` and the scripts in its folder (read, never run): invisible
Unicode, override/hide-from-user phrasing, fake chat markers, long HTML comments, encoded blobs,
download-and-run (`curl | sh`, `iwr | iex`), decode-and-run, credentials or the environment next to
a network call, and request-capture URLs.

- **Tests:** every hostile pattern caught (built at runtime, nothing malicious committed); our own
  secure-ship skill and a typical setup skill stay clean; scripts outside skill folders are ignored.
- **Real-world:** about 1,100 skills: 14 popular public skill repos (anthropics/skills,
  obra/superpowers, K-Dense scientific skills, ...), the author's 45 installed skills and 212
  plugin skills. The first run had 11 high findings in ordinary skills, and **all were false**:
  1. quoting an attack to warn about it ("ignore previous instructions" as an example to resist);
  2. negated rules ("**Never** write without telling the user", "do **not** silently copy");
  3. `<system>` as a template placeholder, and attack tokens listed in documentation;
  4. emoji ZWJ sequences (🧑‍🚀) counted as hidden characters;
  5. a `~/.netrc` recommendation next to a curl example.
  Fixed: quoted text and inline code are ignored for phrasing checks, negated rules don't count,
  emoji joins are allowed, `<system>` and `.netrc` are dropped, and in SKILL.md credential + network
  must be in the same command or code block (scripts keep a 3-line window).
- **After:** every medium/high finding left is in skills that teach attacks (a bug-bounty pack and a
  skill-auditor skill), whose files really do contain these patterns as examples. The author's own
  skills: 0 findings. Plugin skills: 6 low notes.

## Phase 13.5 step 2: toxic flows across tools (2026-11-30)

`toxicflow.trifecta`: one server whose tools together can read content others control, reach
private data and send data out. Tools are classified by verb + object in the tool name (the
description only when the name has no verb). In source mode, legs proven by the code also count
(a fetch of an input URL = in and out; a file read from input = private). Source mode groups tools
by the nearest package.json, so a monorepo of separate servers isn't one server. Live mode also uses
a free-form `url` parameter.

- **Tests:** classification, the trifecta rule, a live fixture plus a `--safe` twin without the
  outbound tool, and a monorepo where each server has only some of the legs.
- **Live, real servers:** server-memory clean. **server-everything was flagged at first, and that
  was wrong:** a notification to the client was counted as "sending out", and the generic words
  "content" and "link" were counted as private and untrusted data. Fixed. Running the old
  server-github (the textbook case) was blocked by the session's safety rules, because it needed a
  placeholder token, so that's still to do.
- **Source, 27 public repos with tool code:** 1 finding, and it's real: the reference "everything"
  server's source has `get-env` (returns environment variables) and `gzip-file-as-resource` (code
  tracing proves it fetches any URL), so injected text could leak the environment through a URL.
  The live check misses it because the URL fetch isn't visible in the live tool list.
- **Limit:** Go and Python servers (github-mcp-server is Go) are judged only in live mode.

## Phase 13.5 step 3: `.audit-mcp-ignore` (2026-11-30)

Accepted findings, each with a reason. Rules without a reason or past their `until` date are
reported and not applied; `ignore.*` warnings and info findings can't be hidden; hidden findings
are counted, unused rules are listed. Used by `scan`, `staged`, the MCP server and the Action;
`--no-ignore`, `--show-ids`.

- **Tests:** parsing, reasons, expiry, the summary and unused-rule notes; end to end through
  `scan` (including `--fail-on` turning green) and `staged` (the hook).
- **This repo:** six rules with reasons hide its 12 deliberate fixture/test findings. The text
  self-scan now shows only things that matter.
- **typescript-sdk:** three rules (tests, e2e tests, examples) hide its 84 placeholder credentials.
  The 11 findings that matter (auth, DNS rebinding, deps) are untouched.

## Phase 13.5 step 4: where packages come from (2026-11-30)

`registry.*`: custom or plain-http registries in `.npmrc` (well-known private ones such as GitHub
Packages are low), plain-text tokens in `.npmrc` (critical, masked), lockfile downloads from other
hosts or git (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`), git/URL dependencies in
`package.json`, and pip custom indexes and `--extra-index-url`.

- **Tests:** every risky source caught with the token masked; a normal npm/yarn/PyPI project with
  `${NPM_TOKEN}`, `npm:` aliases, `workspace:` and `file:` specs is clean.
- **Speed:** line numbers are worked out only for flagged lockfile entries (the first draft did it
  for every entry, which is quadratic on multi-MB lockfiles). Slowest repo: 1.8s.
- **Real-world:** the 31 public repos used before and the author's 4 projects: 0 findings (all use
  the normal registries). Then 7 public repos chosen because they use custom sources, to check the
  check isn't blind: 14 findings, including a real one, a lockfile installing 3 packages over plain
  `http://` from a company registry. Projects adding PyTorch's index with `--extra-index-url` were
  first rated high. That is the exact setup behind the 2022 "torchtriton" attack, but it's very
  common and the index is legitimate, so well-known public indexes are now medium, with that history
  in the explanation.

## Phase 13.6: gaps found by mcp-security-bench (2026-12-01)

[mcp-security-bench](https://github.com/petrusdunker-prog/mcp-security-bench) (31 known-answer
cases: 22 vulnerable, 9 safe look-alikes) scored v0.5.0 at **19 found / 9 missed / 6 false alarms
(68% recall, 76% precision)**. Every miss and false alarm was read by hand; all were real gaps.

- **Added:** tool input destructured out of `request.params` and dispatch tables (low-level
  `Server`); Python `@mcp.tool` flow analysis; Go flow analysis (mark3labs/mcp-go and the official
  go-sdk); prompt-injection checks on descriptions read from source (JS/TS, low-level `ListTools`
  arrays, Python docstrings, Go `WithDescription`) plus a new data-request check; annotations judged
  by what the code calls.
- **Fewer false alarms:** literal lookup tables, helpers whose returns never carry their input,
  encoded-URL builders with a fixed base, single-quote escapes (shell only), fixed programs in a list,
  strict gates (`resolve` + `startsWith(root + sep)`, exact hostname allowlists) that throw, and
  validator-named helpers in Python/Go. The "no destructiveHint" note is gone: the spec defaults it to
  true. Code blocks introduced as red flags in a SKILL.md are now info.
- **Adversarial review (Codex):** 11 ways the new "safe" rules could hide real bugs (quote escaping
  laundering paths, unlinked guards, conditional exits, mutation after a check, deny-lists, own
  `quote()` helpers, ...). Each now has a test (`clearing-bypasses.test.mjs`).
- **Fixtures:** every fix was written against separate fixtures in different styles, not the
  benchmark's cases. After the fixes: **27 / 1 / 0 (96% recall, 100% precision)**; the remaining miss
  is an obfuscated `child_process` load. This number is partly tuned (see the benchmark README).
- **Real world, 69 servers (old vs new, every new finding read):** 18 official/archived servers,
  35 community low-level servers, 15 Python/Go servers.
  - About 20 new true findings in community servers: shell injection through
    `const { name, arguments: args } = request.params` in 5 servers, path control and archive-entry
    names reaching writes in one (`..\` survives a `/` replacement on Windows), plus toxic flows on
    the archived official GitHub and Slack servers, github-mcp-server and mcp-atlassian (the GitHub
    one is the published issue-injection exploit). Names of affected community servers are withheld
    until their maintainers have been told.
  - False alarms found on the way and fixed: lookup-table results, PowerShell `''` escaping, a fixed
    program list, a URL built with `searchParams` (5 in two servers); `str.replace` read as
    `Path.replace` and a temp-file path from a helper (blender-mcp); 24 path findings behind a
    validator in another file (mcp-filesystem-server, Go); a fixed-host URL in a variable (fastmcp).
  - A crash in the Python reader on one fastmcp file took the whole scan down. Fixed, and a reader
    failure on one file is now a "couldn't be analysed" note instead of a crash.
  - Left as is: the official git server reads `<repo>/.git/MERGE_HEAD` with the repo from input
    (true, low value; the repo is checked against `allowed_repository` elsewhere).

## Phase 13.7 (2026-12-03): gaps found by scanning two multi-AI hubs

- **Why:** a manual read of two agent-coordination servers found risks the scan missed, under 33
  generic credential warnings.
- **Fixed:** HOST constants are followed, also into imported files and `env || "::"` defaults;
  hand-written Python servers are recognised and reported as not analysed; new `agent.*` findings
  for AI agents started with approvals off and for installers that pre-approve commands or add hooks;
  credential noise (code between joined strings dropped, test files lowered to LOW).
- **Those two servers:** medium findings 22 -> 2 and 11 -> 1. These were the tuning cases.
- **12 other repos, old vs new:** 2 new findings, both in one server that starts Claude with approvals
  off (its README says so). No finding disappeared; 61 test-file credential warnings went to LOW.
- **Benchmark:** unchanged at 27 / 1 / 0 (96% recall, 100% precision). It has no cases for `agent.*` yet.
- **Known misses:** the same flags in Go, Rust or JSON profiles (one of the 12 does this in JSON).
- **Adversarial review (Codex, 8 findings, each reproduced first):** fixed deny-list names hiding flags
  that are really used, settings written as one object, HOST hidden by the same name in an unrelated
  function, client handler tables read as servers, and passphrases lowered as "sentences" (rule
  removed). One example didn't reproduce as written, but a close variant did and is fixed.
- **Scan stall:** a large one-line file of repeated flags kept the new check busy for over 4 minutes.
  Now about 30 ms for 900 KB, with a test. Matches per file are capped (2,000 read, 50 reported).
- **After the fixes:** 241 tests; benchmark and the 12-repo comparison unchanged.
