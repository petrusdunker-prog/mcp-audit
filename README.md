# mcp-audit

[![npm](https://img.shields.io/npm/v/@petrusdunker/audit-mcp)](https://www.npmjs.com/package/@petrusdunker/audit-mcp)
[![CI](https://github.com/petrusdunker-prog/mcp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/petrusdunker-prog/mcp-audit/actions/workflows/ci.yml)
[![audited with audit-mcp](https://img.shields.io/badge/audited%20with-audit--mcp-2b7a4b)](https://github.com/petrusdunker-prog/mcp-audit)

A security auditor for MCP (Model Context Protocol) servers. Checks for missing
authentication, vulnerable dependencies, leaked secrets, and overly broad tool
permissions — the kind of issues that show up repeatedly across public MCP
servers today.

## Status: v0.6.0 (fewer false all-clears, AI permissions, install scripts)

Also runs as an MCP server (`serve`), a Claude skill (`install-skill`) and a
pre-commit hook (`init-hook`). See the sections below.

New in v0.6.0:

- **What it lets other AIs do:** code that starts an AI agent with its
  permission prompts off (`--dangerously-skip-permissions`, `bypassPermissions`,
  `danger-full-access`, `--yolo`), and installers that pre-approve commands or
  add hooks in your AI tool's settings. Only registering an MCP server isn't
  flagged. Reads JS/TS, Python and shell/PowerShell.
- **Fewer false all-clears:**
  - A repo's own `.audit-mcp-ignore` can't hide everything any more, and a
    hidden HIGH/CRITICAL is named. `--ignore-file` applies your own rules
    to code you don't trust.
  - MCP SDK v2 servers (`setRequestHandler("tools/call")`, Python
    `on_call_tool=`, the new HTTP transports) are recognised.
  - A `SKILL.md` over 1 MB is still checked (the first 1 MB) and flagged.
  - `--fail-on` fails when `live` or `probe` couldn't connect at all.
  - Baselines report a finding that got worse (LOW to CRITICAL).
  - `live` and `probe` read every page of a server's tool list.
- **Install scripts:** `preinstall`/`install`/`postinstall` in package.json
  are listed (npm runs them on everyone's machine at install); MEDIUM if
  they download or decode something.
- **Less noise:** 3 or more credential guesses in test files become one
  finding that lists every spot (26 lines to 1 on context7).

New in v0.5.0 (Phase 13.5):

- **Agent skills:** every `SKILL.md` and the scripts beside it are checked
  for hidden instructions, download-and-run (`curl | sh`), decode-and-run
  payloads, and credentials or the environment handled next to a network
  call. Quoted examples and negated rules ("never do X") don't count.
- **Toxic flows:** flags a server whose tools together can read content
  others control, reach private data and send data out, so text planted in
  a web page or issue can chain them into a leak. Live and source modes.
- **`.audit-mcp-ignore`:** accept findings with a required reason and an
  optional expiry date (see below).
- **Package sources:** custom or plain-http registries in `.npmrc` and
  lockfiles, tokens in `.npmrc`, git/URL dependencies, and pip
  `--extra-index-url` (the dependency-confusion setup).

Three scan modes:

- **Mode A — source scan** (`mcp-audit scan <path>`): static analysis of a
  cloned MCP server's code and config.
  - Auth check, per HTTP endpoint. Finds each file that actually creates a
    network transport or web server (not just mentions one). For each, it
    looks for code that checks credentials on *incoming* requests
    (Authorization/API-key header reads, OAuth, JWT verification, known
    auth middleware) in that file or files within two imports of it, or
    failing that a loopback bind / Origin check in the endpoint file itself.
    Comments, test files and dev-only servers (`dev/`, `scripts/`, mocks)
    are ignored. A key the server uses to call *another* API doesn't count
    as protecting the server (it's reported as "unclear"). stdio-only
    servers are marked not-applicable.
  - Network exposure, per HTTP endpoint without auth: listening on every
    interface (`listen(port)` with no host, or `0.0.0.0`: HIGH), a local
    MCP endpoint with no Host/Origin check (DNS rebinding: MEDIUM), and CORS
    allowing any origin (MEDIUM, cancelled by an Origin check). A
    `listen(port)` wrapper around an explicit loopback listen is recognised.
  - npm dependency vulnerability check. Resolves each dependency's exact
    version from `package-lock.json` when present (otherwise falls back to
    the semver range in `package.json`, flagged as less reliable), then
    queries [OSV.dev](https://osv.dev) for known CVEs. Other ecosystems
    (pip, etc.) aren't covered yet.
  - Secret leakage check. 23 specific, low-false-positive known credential
    formats at CRITICAL: AWS, GitHub, Slack, Stripe (live + restricted),
    Google API keys and OAuth secrets, private key blocks, and the keys
    AI-built apps leak most (OpenAI, Anthropic, Supabase `service_role` and
    secret keys, Hugging Face, Groq, xAI, Replicate, npm, SendGrid, Slack
    and Discord webhooks, database URLs with a real password). Supabase's
    public anon key, localhost/dev-default database URLs and templated
    passwords are not flagged. Plus a noisier generic "credential-sounding
    name assigned a literal string" heuristic at MEDIUM, filtered against
    obvious placeholders.
  - Browser exposure check. Flags variables with a browser-public prefix
    (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_`, ...)
    whose name says they're secret (`SECRET`, `SERVICE_ROLE`, `PASSWORD`,
    ...) or that hold a key for a provider whose keys must stay on a server
    (OpenAI, Anthropic, Groq, ...), in `.env` files and in code that reads
    them. Publishable keys (Supabase anon, Stripe publishable, Firebase,
    Mapbox) are left alone. It also scans build output (`dist/`, `build/`,
    `.next/static`, `out/`, including `apps/*/` in monorepos), which the
    normal scan skips, for keys baked into the bundle, and reports shipped
    source maps.
  - `.env` file check. Asks git which `.env` files are tracked (committed
    with values: HIGH) or not ignored (one `git add .` away: MEDIUM).
    Templates (`.env.example`, `.env.sample`, ...) and files with only
    empty values are fine. Without git, it falls back to `.gitignore`.
  - Git history (`scan --history`). Reads git history with the same
    patterns and reports keys that were **deleted from the files but are
    still in old commits** (every clone still has them). Keys still in the
    current files, including renamed ones, are left to the normal check.
    Bounded by commit/byte limits that report INCOMPLETE when hit.
  - gitleaks (`scan --gitleaks`). If gitleaks is installed, runs it over
    files and history with `--redact` and merges its 150+ formats into the
    report. Missing gitleaks is reported as INCOMPLETE, never as clean.
  - Covered file types include JS/TS, JSON/YAML/TOML/INI/.env, HTML (inline
    scripts in single-file apps), Vue/Svelte/Astro, Python, Go, Ruby, PHP,
    Java/Kotlin, C#, Rust, shell/PowerShell, Terraform and XML/properties.
  - Noise control, tuned on real repos: key-shaped values in test files
    (`*.test.ts`, `_test.go`, `test_*.py`, `testdata/`, ...) are MEDIUM
    ("likely a fake, verify"), obviously synthetic values (`ghp_xxxxxxxx`,
    `AKIAABCDEFGH...`) are ignored (never for private keys, whose real
    bodies contain runs of `A`), and a Google key inside a Firebase web
    config is LOW, because Firebase web keys are public by design.
  - Tool input flow (JS/TS, Python, Go). Parses JS/TS code (Babel) and follows each MCP
    tool's input, from `registerTool`, `server.tool` or a `CallToolRequestSchema`
    dispatcher (constant names and wrapped handlers included), through
    variables, same-file helpers, class methods (`this.x()`, `this.#x()`)
    and imported functions (two hops), to dangerous calls. Each finding has
    a confidence level, and a check on the input found first lowers its
    severity but never hides it. Python (`@mcp.tool`
    functions) and Go tool handlers are followed too, with a lighter
    line-by-line read. Hand-written Python servers (no SDK) are reported as
    not analysed.
    - Command injection: input reaching `exec`/`execSync`, `spawn` with
      `shell: true` or `spawn("sh", ["-c", ...])`, `execaCommand`, `eval`,
      `new Function` or `vm`, or choosing which program runs.
    - Path traversal: input reaching `fs`/`fs/promises`/`fs-extra` paths
      with no folder limit (reads HIGH, writes/deletes CRITICAL, creating
      folders MEDIUM). `validatePath()`-style helpers, `path.basename`, and a
      `startsWith`/`path.relative` check on the same variable are recognised.
    - A sink only counts when the call really comes from the module (a local
      `truncate()` or `exec()` helper is not `fs.truncate`/`child_process.exec`),
      including aliased imports and `promisify(exec)`. A check only lowers a
      finding if it's on the variable that reaches the call.
    - SSRF: input choosing the host of `fetch`/`axios`/`got`/`http(s).get`/
      `undici`/`ky` requests (HIGH). A host fixed by the code (a literal
      `https://host/` prefix, or a base URL constant, also through a
      variable) is fine; a hostname allowlist on the parsed URL lowers it.
    - Misleading tool annotations (scan and live): a tool labelled
      `readOnlyHint: true` whose name starts with a write verb or contains
      a destructive one (HIGH: clients may auto-approve read-only tools), a
      deleting tool with `destructiveHint: false` (MEDIUM), or with no
      destructive label (LOW, grouped when many).
    - Above 5 near-identical findings (a toolkit whose tools all open files
      by design), they're grouped into one finding listing the tools.
  - **Found secrets are never repeated in output.** Reports show a masked
    preview (first 4 characters and the length), and every finding from
    every mode passes a final redaction step before it's printed, saved as
    a baseline or turned into SARIF.
- **Mode B — live introspection** (`mcp-audit live <command> [args...]` or
  `mcp-audit live --url <url>`): connects to a running MCP server and lists
  its declared tools.
  - With `--url`, the connection attempt itself *is* the auth check — if it
    succeeds with zero credentials offered, that's flagged.
  - Prompt injection in what the server returns, not just tool metadata:
    the server's `instructions` (many clients put them in the system
    prompt), prompt templates (metadata, and the content of prompts that
    need no arguments), resource metadata, and resource contents with
    `--read-resources`. Only read-only protocol methods are used. `probe`
    also scans every tool result it receives.
  - Permission-scope-mismatch check: flags a tool whose name reads as a
    narrow getter (`get_`/`read_`/`list_`/...) but whose description admits
    a mutating action (delete/write/modify/create/exec/...). Only catches
    this one specific pattern, not over-broad permissions in general.
  - Prompt-injection check: scans every tool's full metadata (name,
    description, and declared input schema — a parameter's own description
    can carry an injection as easily as the tool's) for three documented,
    narrow techniques: a fake system/role marker (`SYSTEM:`, `[INST]`,
    `<|im_start|>`, ...), language aimed at overriding the calling model's
    behavior rather than describing the tool ("ignore previous
    instructions", "without telling the user", ...), and hidden/invisible
    Unicode characters (zero-width spaces, Unicode Tag characters, bidi
    overrides — the "ASCII smuggling" technique). Not a general "sounds
    suspicious" filter — three specific, documented patterns, nothing else.
- **Mode C — dynamic probing** (`mcp-audit probe <command> [args...]`,
  **opt-in, never run as part of `scan`/`live`**): the only mode that
  actually *calls* a tool rather than reading metadata about it. Read the
  "Dynamic probing" section below in full before using this — it carries
  real blast-radius in a way nothing else here does.
  - Input-validation check: for every tool whose name already passes the
    read-only heuristic, derives a small set of deliberately malformed
    arguments from the tool's own declared schema (missing required
    fields, wrong types, out-of-declared-bounds values, oversized strings)
    and calls it, checking whether the server validates or accepts/crashes
    on each.
  - Rate-limit check: a small, capped burst of repeated calls (10, not an
    unbounded flood) against one read-only-named tool, checking whether
    any response mentions rate-limiting/throttling explicitly.

This is a heuristic tool, not a guarantee. It's intentionally conservative —
each check so far has been tuned against real false positives found by
testing against the official `modelcontextprotocol/servers` reference repo,
not just synthetic fixtures:
- **Auth check**: the loopback+Origin-validation pattern used by every
  server there is its own weaker "restricted but uncredentialed" tier
  (MEDIUM), not lumped in with no protection at all (HIGH).
- **Dependency check**: caught a real, currently-open memory-exhaustion DoS
  in the `zod` version the filesystem server depends on.
- **Permission check**: an early wordlist (`all`/`every`/`admin`) would have
  flagged the reference server's own `get-env` debug tool ("Returns all
  environment variables...") as a false positive; the wordlist was narrowed
  to specific mutating verbs before shipping.
- **Secret check**: scanning a real security-conscious project
  (`AgentValet/AgentValet`) turned up 12 false positives from code that
  itself handles/validates secrets rather than leaking one — see
  `VALIDATION.md` and the Known Limitations section below.
- **Prompt-injection check**: validated against 53 tools across 5 real
  servers (the official reference server, two more official servers, and
  two popular community servers) with zero false positives so far — see
  `VALIDATION.md` for the real text-extraction bug this testing caught
  before it shipped.
- **Dynamic probing**: validated against 3 real official servers (not
  community servers this time — see "Dynamic probing" below for why).
  Caught a real false positive before it shipped: an early version flagged
  the reference server's own `get-sum` tool for "accepting" an extreme
  negative number as a required field, but a plain `number` with no
  declared `minimum`/`maximum` has no actual out-of-bounds value — a sum
  function correctly summing a large negative number isn't a validation
  gap. Fixed by only generating an "extreme" value when the schema
  actually declares a bound to violate.

## Quick start

No install needed (Node 18+):

```bash
npx @petrusdunker/audit-mcp scan ./path/to/mcp-server
npx @petrusdunker/audit-mcp live npx -y @modelcontextprotocol/server-everything
npx @petrusdunker/audit-mcp config   # check YOUR AI clients' MCP configs for plain-text keys
```

`config` reads the MCP config of the AI clients on your machine (Claude
Code, Claude Desktop, Cursor, Windsurf, Gemini CLI, Codex, VS Code), or the
files you pass, and flags any server whose `env`, `headers`, arguments or
URL hold a credential as plain text. References like `${GITHUB_TOKEN}` or
`${input:token}` are fine. It only reads, and found values are always
masked. `scan` runs the same check on MCP config files inside a project
(`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, ...).

Or install it globally with `npm i -g @petrusdunker/audit-mcp` and run `audit-mcp scan .`

### secure-ship: a guided pre-release check in Claude Code

```bash
npx @petrusdunker/audit-mcp install-skill            # for all your projects (~/.claude/skills)
npx @petrusdunker/audit-mcp install-skill --project  # just this project
```

Then ask Claude "is this safe to ship?" (or type `/secure-ship`). The skill
has Claude scan the project, check every serious finding against the code,
explain it in plain words, propose fixes and ask before making them,
re-scan, and end with a ship report: what was fixed, what only you can do
(like rotating a leaked key), and what a scan can't cover (database rules,
rate limits). Secrets stay masked throughout, and Claude won't rotate keys
or rewrite git history on its own. The skill is pinned to the audit-mcp
version that installed it.

### Block leaked keys before they're committed

```bash
npx @petrusdunker/audit-mcp init-hook
```

This adds a git pre-commit hook that checks the files you're committing
(the staged version, exactly what will go into the commit) for API keys and
`.env` files, and stops the commit if it finds one. Values are masked in its
output. If you already have a pre-commit hook, it's kept: the check is added
at the top, and running `init-hook` again updates it rather than duplicating
it. It also works with husky (`.husky/pre-commit`).

- About 1–2 seconds per commit. It runs from npm's cache, so it also works
  offline after the first run.
- Blocks at `high` and above by default (`--fail-on medium` to be stricter).
  Keys that look like test values in test files are only noted.
- False positive? `git commit --no-verify` skips it once.
- Run the same check by hand any time: `audit-mcp staged`.

### Accepting a finding: `.audit-mcp-ignore`

Put a `.audit-mcp-ignore` file in the scanned folder. One rule per line: a
finding id (`*` matches anything), a colon, and **why** it's accepted.

```
# test fixtures use fake keys on purpose
secret.*.test-fixtures/*      : fake keys used by our tests
toolflow.ssrf.src/proxy.ts.*  : host is checked by the gateway until 2027-03-01
```

- A rule without a reason is reported and **not applied**.
- `until YYYY-MM-DD` makes a rule expire. After that date it stops working
  and is reported, so accepted risks get looked at again.
- Hidden findings are always counted ("12 finding(s) hidden by
  .audit-mcp-ignore"), and rules that match nothing are listed.
- A rule must start with a check family and narrow it down: `*` or
  `toolflow.*` is refused and reported, because it would hide everything (or
  a whole check).
- If a hidden finding is HIGH or CRITICAL, the summary says so as a LOW
  finding ("including 1 CRITICAL") rather than a quiet note.
- `scan`, `staged` (the pre-commit hook) and the GitHub Action use it.
  `--no-ignore` shows everything; `--show-ids` prints ids to copy into rules.
- **Scanning code you didn't write?** The ignore file was written by the same
  person as the code. Use `--no-ignore`, or `--ignore-file <your-file>` to
  apply your own rules instead. The MCP server (`serve`) doesn't apply a
  folder's ignore file unless the AI passes `apply_ignore_file: true`.
- Review changes to this file like code (for example with CODEOWNERS): a rule
  added in a pull request can hide a real problem.

### Use it from Claude (or any MCP client)

`audit-mcp serve` runs it as an MCP server, so you can ask your AI
assistant "check this project for leaked keys and security holes".

```bash
# Claude Code: scans are limited to the folder you start it in
claude mcp add audit-mcp -- npx -y @petrusdunker/audit-mcp serve

# Any client (Claude Desktop, Cursor, ...): list the folders it may scan
{ "mcpServers": { "audit-mcp": {
    "command": "npx",
    "args": ["-y", "@petrusdunker/audit-mcp", "serve", "--root", "/path/to/projects"] } } }
```

It has two tools, `scan_repo` and `check_mcp_configs`, and is built to be
safe to hand to a model that might be prompt-injected:

- **Read-only, local only.** There is no `live` or `probe` tool, because those
  start or connect to other servers.
- **Locked to your folders.** Every path is resolved (symlinks followed) and
  must be inside a `--root` (default: the current folder). `..`, absolute
  paths and links that lead elsewhere are refused.
- **Secrets stay masked**, as in the CLI.
- **Scanned text is treated as hostile.** Invisible and control characters
  are stripped from tool names and file names before the model sees them,
  and every result says it is data, not instructions.
- `scan_repo` looks dependencies up on OSV.dev unless you pass
  `check_dependencies: false`.

## Usage (from source)

```bash
npm install
npm run build

# Mode A — static scan of a cloned repo
node dist/cli.js scan ./path/to/cloned-mcp-server

# Mode B — stdio target
node dist/cli.js live npx -y @modelcontextprotocol/server-everything

# Mode B — HTTP target (no credentials sent)
node dist/cli.js live --url http://127.0.0.1:3001/mcp

# Output formats: text (default), json, sarif
node dist/cli.js scan ./path --format json
node dist/cli.js scan ./path --format sarif > results.sarif
node dist/cli.js live --format json npx -y @modelcontextprotocol/server-everything  # flags must come BEFORE the stdio command

# Exit 1 if any finding is at least this severe — for CI. Also exits 1,
# at any level, when live/probe couldn't connect: nothing checked isn't a pass.
node dist/cli.js scan ./path --fail-on high
```

### Dynamic probing

**Read this before using `probe` — it's different from everything else in
this tool.** Every other command only ever reads something: a file, a
cloned repo, a declared tool list. `probe` actually *calls* tools, which
means a call can have a real side effect, not just report on one.

```bash
node dist/cli.js probe npx -y @modelcontextprotocol/server-everything
```

Four rails are built into the command itself, not just documented:

1. **Stdio only — there's no `--url` option on this command at all.** A
   stdio target is something you're launching yourself, locally, right
   now; a URL could be anyone's remote infrastructure. This tool will not
   dynamically probe a target over the network.
2. **Only tools that pass every safety rule are called.** The name must
   look read-only (`get_`/`read_`/`list_`/`fetch_`/...), the name and
   description must not mention changing, sending or spending anything
   (delete, update, send, email, pay, charge, post, deploy, ...), and the
   tool must not declare `destructiveHint: true` or `readOnlyHint: false`.
   Annotations can only *block* a call, never allow one: they are written
   by the server itself, so a `readOnlyHint: true` label is not trusted.
   Every skipped tool is listed with its reason. `--allow-writes` calls
   them anyway, by your explicit choice (input is still malformed).
3. **Every argument sent is deliberately malformed** (empty, wrong-typed,
   out-of-declared-bounds, oversized) — never real-looking data. The point
   is testing whether the tool validates its input, not using the tool for
   its real purpose.
4. **The rate-limit burst only sends input that should be rejected**
   (the tool's required fields left out), so it is never 10 real
   executions. If no probed tool has required fields, the burst is
   skipped.

Even with those rails, "only calls read-only-named tools" is a heuristic
about a name, not a guarantee about behavior — a tool can be named `get_x`
and still do something you wouldn't want done 10+ times in a row (the rate
check) or with garbage input (the validation check). Only run this against
a server whose tools you've actually looked at, ideally one you wrote or
one you're already comfortable calling by hand.

### Drift detection (baselining)

A scan is a snapshot. `--baseline`/`--write-baseline` give it memory between
runs, so you can ask "what changed" instead of re-reading the same report
every time:

```bash
# First time: accept the current state as the baseline
node dist/cli.js scan ./path --write-baseline .mcp-audit-baseline.json

# Later: diff against it — only NEW, WORSE (same finding, higher severity)
# and RESOLVED findings are shown; unchanged ones are silent
node dist/cli.js scan ./path --baseline .mcp-audit-baseline.json

# --fail-on in baseline mode only looks at NEW and WORSE findings
node dist/cli.js scan ./path --baseline .mcp-audit-baseline.json --fail-on critical

# Diff against the old baseline, then accept the new state in one command
node dist/cli.js scan ./path --baseline .mcp-audit-baseline.json --write-baseline .mcp-audit-baseline.json
```

The baseline file is meant to be committed to the repo, like a lockfile —
update it the same way you'd accept an updated snapshot test, after
reviewing what changed. `--baseline` doesn't support `--format sarif` (SARIF
results aren't naturally "new vs. resolved" — see the GitHub Action section
for how the two combine instead). Mode B (live) baselining isn't supported
yet — only `scan`.

The diff works by comparing finding ids between two reports, not by hashing
files — every finding already has a stable id (`deps.vuln.lodash`,
`perm.scope-mismatch.get_user_profile`), so a baseline is just a saved
report and diffing means set-comparing two id lists. That only works if an
id doesn't drift for reasons that have nothing to do with the underlying
issue — the generic secret check originally keyed a finding on the matched
text's character offset in the file, which shifts whenever unrelated
content earlier in the file changes, and would have produced false
new+resolved pairs for the exact same literal match on every unrelated
edit. It's now keyed on a hash of the matched content instead. Worth
knowing if you're reading raw JSON reports or building on top of this:
finding ids are designed to be stable across unrelated changes, not just
stable within one run.

### GitHub Action

Published at [petrusdunker-prog/mcp-audit](https://github.com/petrusdunker-prog/mcp-audit).
`action.yml` at its root makes it usable as a composite action from any other
repo:

```yaml
- uses: petrusdunker-prog/mcp-audit@v0.6.0   # pin a release tag (or a commit SHA)
  with:
    path: .                                   # repo to scan, default "."
    fail-on: high                             # optional; omit to never fail the job on findings
    baseline-file: .mcp-audit-baseline.json    # optional; see below
permissions:
  security-events: write  # required for the SARIF upload step
```

Without `baseline-file`: it builds the tool, runs `scan --format sarif`,
uploads the result via `github/codeql-action/upload-sarif` (alerts show up
in the repo's Security tab), and — if `fail-on` is set — fails the job
afterward without needing a second scan.

With `baseline-file` set to a committed baseline (see "Drift detection"
above — create and commit this yourself first; the Action never writes one
for you, since the whole point is a human reviewing what's being accepted):
the SARIF pass still runs and uploads the full current state regardless, but
`fail-on` is evaluated by a separate diff-against-baseline pass instead, so
it only fails the job on findings that are NEW since the baseline — not the
whole scan. That pass's output also lands in the run's job summary. This is
genuinely two scans in that mode (SARIF can't represent "new vs. resolved"
the way a diff can), both still run after the point where alerts have
already been uploaded.

#### A badge for your README

Put the action in its own workflow file, e.g. `.github/workflows/audit-mcp.yml`:

```yaml
name: audit-mcp
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: petrusdunker-prog/mcp-audit@v0.6.0
        with:
          fail-on: high
```

Then add its status badge to your README. It turns red when a push brings
in a high or critical finding:

```markdown
[![audit-mcp](https://github.com/OWNER/REPO/actions/workflows/audit-mcp.yml/badge.svg)](https://github.com/OWNER/REPO/actions/workflows/audit-mcp.yml)
```

The badge shows the result of the latest run. It's a sign the checks ran and
passed, not a guarantee that the project is secure.

See `.github/workflows/ci.yml` for this repo's own CI, including a
self-scan job that dogfoods the action — with a real baseline
(`.mcp-audit-baseline.json`, committed in this repo) and `fail-on: critical`
against it, so it only fails on something genuinely new, not the
intentional findings in `test-fixtures/`.

## Test fixtures

`test-fixtures/` holds minimal fixtures used to deterministically validate
each check without depending on the real OSV.dev database state flipping
underneath a future test run (the vulnerable one is pinned to a package
version with a long-settled historical CVE, so it won't age out):

- `stdio-only/`, `http-no-auth/`, `http-with-auth/` — auth-check branches.
- `vulnerable-deps/`, `clean-deps/` — dependency-check branches (`lodash@4.17.15`
  has several known CVEs; `commander@13.1.0` doesn't).
- `secret-known/`, `secret-generic/`, `secret-clean/` — secret-check branches
  (fake-but-correctly-shaped AWS/GitHub/private-key credentials, low-entropy
  so they don't trip a real scanner the way an earlier draft did on push; a
  generic credential-sounding assignment; env-var-only, no literals).
- `secret-known-placeholder/` — the exact real-world false positives found
  scanning AgentValet/AgentValet (AWS's own canonical example key, a
  GitHub-token-shaped placeholder, etc.) — should produce zero findings.
- `live-permission-mismatch/` — a tiny **runnable** stdio server (unlike the
  non-`live-*` fixtures above) with one tool whose name/description
  deliberately mismatch, used to validate the Mode B permission check
  end-to-end:
  `node dist/cli.js live --format json npx tsx test-fixtures/live-permission-mismatch/server.ts`
- `live-prompt-injection/` — another runnable stdio server, with one benign
  tool and three carrying a different injection technique each (fake role
  marker, override language, hidden Unicode), used to validate the
  prompt-injection check end-to-end.
- `live-dynamic-probe/` — a runnable stdio server with a well-validated
  tool (negative control), a tool with no validation at all, a tool that
  always hangs past the probe's timeout (must be reported as "slow", not
  a crash), and trap tools that log to `trap.log` if ever called: a
  mutating name, side-effect words in the description, a
  `destructiveHint: true` annotation, a falsely-labelled
  `readOnlyHint: true` tool, and one with no required fields. The test
  fails if any trap fires.
- `live-probe-crash/` — a server whose first tool kills the process, to
  check that a real crash is HIGH and the probe stops and says so.

Everything else is read as text only, never executed. (The committed Slack
token test is the exception that proves this isn't just a formality — it's
tested at runtime instead, in `test/secret-stability.test.mjs`, specifically
*because* a committed one trips GitHub's own push protection.)

`npm test` runs all of the above as a real regression suite
(`test/fixtures.test.mjs`, via Node's built-in test runner) instead of the
one-off manual checks used while building each phase — this is what CI runs.

## Known limitations

- **The auth check follows relative imports only, two hops deep.** Auth
  applied through a package alias, dependency injection or a framework's
  config file may not be seen, which gives an "unclear" or "no auth"
  verdict to verify by hand. (Since v0.1.1 each endpoint is judged on its
  own, so a protected server in a monorepo no longer hides an unprotected
  sibling.)
- **Dependency check only resolves top-level `package-lock.json` entries**,
  not nested/hoisted workspace members — in an npm-workspaces monorepo,
  scan each workspace member's own directory (where its `package.json` is),
  not just the root.
- **AI-permission checks don't read Go, Rust or JSON profiles**, so an agent
  started with approvals off from those isn't seen. They also can't tell
  whether the agent runs inside a real sandbox.
- **Hand-written Python MCP servers (no SDK) are recognised but not analysed.**
  The report says so.
- **The generic secret heuristic is noisy on real codebases** — validated
  against 17 real public MCP servers (see `VALIDATION.md`), its two biggest
  false-positive sources are test/e2e fixture values and documentation prose
  that merely mentions `token=`/`secret:` syntax inside a comment. This is
  why it sits at MEDIUM with "verify manually" wording rather than CRITICAL —
  but don't read a MEDIUM hit as "probably a real leak" without checking.
- **Known-format patterns can still false-positive on code that *handles*
  secrets rather than leaking one** — found by scanning a real security-
  conscious project (`AgentValet/AgentValet`) that itself parses/validates
  private keys and tokens. Fixed what was reproducible: the private-key and
  Slack-token patterns now require real key material/token structure (not
  just the header/prefix), and every known-format match is checked against
  an obvious-placeholder filter (catches AWS's own canonical
  `AKIAIOSFODNN7EXAMPLE`, `ghp_EXAMPLE...`, etc.). What's *not* fully
  fixed: a pattern can still match inside code whose job is literally to
  detect or compare against that exact shape (a string-comparison check
  against an API's own regex, for instance) — there's no general way to
  tell "this is a stored value" from "this is a shape being checked for"
  without deeper code analysis than this tool does.
- **Dynamic probing only exercises what it can derive from a declared
  schema, and only on tools whose name already looks read-only.** A
  `boolean`/`array`/`object` field, or a `number`/`string` field with no
  declared bound, has no "extreme" value this check can justify sending —
  those fields fall back to a plain valid value rather than being tested.
  The rate-limit check is a small, capped burst (10 calls); a server that
  only throttles at higher volume won't show anything here, and that's
  reported as "nothing observed at this scale," not "no rate limiting
  exists." Validated against official reference servers only, not a
  community sample like the other checks — see `VALIDATION.md` for why
  that line was drawn differently here.
- Every check here is a heuristic, not a guarantee — see the specific
  caveats in each check's own section above.

## Roadmap

1. ~~Scaffolding~~
2. ~~Auth check (source + live)~~
3. ~~Dependency vulnerability check (OSV.dev)~~
4. ~~Secret leakage + permission over-reach checks~~
5. ~~Reporting polish (SARIF) + GitHub Action~~
6. ~~Validation run against public servers + publish findings~~ (see `VALIDATION.md`)
7. ~~Drift/integrity detection~~ — diffs two scans by finding id (a baseline
   is just a saved report) rather than hashing raw files; `scan` gets
   `--baseline`/`--write-baseline`; validated against real history (two
   snapshots of the official filesystem server 12 weeks apart — see
   `VALIDATION.md`); wired into the Action via `baseline-file`, dogfooded on
   this repo's own CI with a real committed baseline. Mode B (live)
   baselining and pairing "same category got worse" into one escalation
   entry are still out of scope — plain new/resolved already does the job.
8. ~~Prompt-injection heuristics~~ — three narrow, documented techniques
   (fake role marker, override language, hidden Unicode) scanned across a
   tool's full metadata including its input schema, on Mode B only.
   Validated against 53 tools across 5 real servers, zero false positives
   so far — see `VALIDATION.md`, including a real text-extraction bug this
   testing caught (`JSON.stringify` escapes a real newline to a literal
   `\n`, which glues a word character in front of whatever follows and can
   silently defeat a `\b` boundary check right where a fake role marker
   realistically sits — on its own line). Mode A (static) coverage and
   output-content scanning (vs. just declared metadata) are both out of
   scope — this tool only ever introspects a tool list, it never calls one.
9. ~~Dynamic/live probing~~ — a new, deliberately separate opt-in command
   (`mcp-audit probe`, never part of `scan`/`live`): input-validation
   testing (malformed args derived from a tool's own schema) and a capped
   rate-limit check, only ever against stdio targets (no `--url`) and only
   ever calling tools whose name already looks read-only. The first mode
   in this tool that actually calls a tool rather than reading metadata
   about it — see the README's own "Dynamic probing" section for the
   safety rails that distinction demanded. Caught and fixed a real false
   positive before shipping (an unbounded numeric field flagged as
   "accepting" a merely large number) — see `VALIDATION.md`.

This closes out the originally-planned roadmap (phases 0-9) end to end.

10. ~~No false all-clears~~ (v0.1.1): checks that can't run say so instead of reporting clean.
11. ~~Leak coverage~~ (v0.2.0): masking, AI-provider keys, `config`, browser exposure, `.env` in
    git, `--history`, `--gitleaks`.
12. ~~Deep MCP checks~~ (v0.3.0): command injection, path traversal and SSRF traced from tool
    input; network exposure; injection in returned text; misleading annotations; confidence.
13. ~~Inside the coding workflow~~ (v0.4.0): `serve` (MCP server), the secure-ship skill,
    `init-hook` / `staged`, badges, and release through npm trusted publishing.
13.5. ~~Skills, toxic flows, ignore file, package sources~~ (v0.5.0): scanning skill files, toxic flows across tools, an ignore file with reasons, and where
    packages are downloaded from.
13.6. ~~Fewer false all-clears~~ (v0.6.0): a scanned repo's ignore file, MCP SDK v2, oversized
    skills, connection failures, findings that got worse and paged tool lists no longer pass
    as clean; AI-permission checks, install scripts, grouped test-file guesses.
14. Scan 50–100 public servers, disclose privately, publish the results.

**Explicitly out of scope for this roadmap:** watching actual tool-call
traffic in real time to catch a tool doing something beyond what it was
asked for a given invocation. That's a fundamentally different product (a
proxy/interceptor sitting between the agent and the server, not a scanner)
and isn't planned as an extension of this tool.
