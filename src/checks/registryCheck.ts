import { readFile } from "node:fs/promises";
import path from "node:path";
import type { Finding, Severity } from "../types.js";
import { walkRepo, walkLimitFindings } from "../fileWalk.js";
import { toRelPosix } from "../relPath.js";
import { lineOf } from "../lineOf.js";
import { maskSecret } from "../mask.js";

/**
 * Where packages are downloaded from. A custom or plain-http registry, a
 * lockfile pointing somewhere unexpected, git/URL dependencies and pip's
 * --extra-index-url all change who decides what code gets installed.
 */

const NPM = "registry.npmjs.org";
const YARN = "registry.yarnpkg.com"; // mirror of npm
// Well-known private registries: still worth knowing about, but expected.
const KNOWN_PRIVATE = /(^|\.)(npm\.pkg\.github\.com|pkgs\.dev\.azure\.com|jfrog\.io|artifactory|nexus|gitlab\.com|codeartifact\.[a-z0-9-]+\.amazonaws\.com|npm\.fontawesome\.com|registry\.npmmirror\.com)$/i;

// Big public indexes (PyTorch wheels etc.): legitimate, but the
// extra-index pattern is still the dependency-confusion setup.
const WELL_KNOWN_PY = /(^|\.)(download\.pytorch\.org|download\.openmmlab\.com|pypi\.nvidia\.com|data\.pyg\.org|storage\.googleapis\.com)$/i;

const FILES = new Set([".npmrc", "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "pip.conf"]);
const isRequirements = (n: string) => /^requirements.*\.(txt|in)$/i.test(n);

function hostOf(url: string): string | undefined {
  try {
    return new URL(url).host.toLowerCase();
  } catch {
    return undefined;
  }
}

function registryFinding(file: string, line: number, url: string, what: string): Finding | undefined {
  const host = hostOf(url);
  if (!host || host === NPM || host === YARN) return undefined;
  const insecure = url.toLowerCase().startsWith("http://");
  const known = KNOWN_PRIVATE.test(host);
  const severity: Severity = insecure ? "high" : known ? "low" : "medium";
  return {
    id: `registry.${insecure ? "insecure" : "custom"}.${file}.${host}`,
    severity,
    confidence: "high",
    title: insecure ? `${what} uses a registry over plain http (${host})` : `${what} uses a custom registry (${host})`,
    detail: insecure
      ? `${file} downloads packages from http://${host}. Without https, anyone on the network path can swap in their own code during install. Use https.`
      : `${file} points package installs at ${host} instead of the public npm registry. ${known ? "This is a well-known private registry, which is normal for company packages." : "Make sure you trust whoever runs it: it decides what code gets installed."} If it mirrors public packages, check it doesn't let someone publish a package with your private package names (dependency confusion).`,
    location: { file, line },
  };
}

async function scanNpmrc(text: string, file: string): Promise<Finding[]> {
  const out: Finding[] = [];
  for (const m of text.matchAll(/^\s*((@[\w.-]+:)?registry)\s*=\s*(\S+)/gm)) {
    const f = registryFinding(file, lineOf(text, m.index ?? 0), m[3], `${m[2] ? `Scope ${m[2].slice(0, -1)}` : ".npmrc"}`);
    if (f) out.push(f);
  }
  for (const m of text.matchAll(/^\s*(\/\/[^\s:]+\/)?:?(_authToken|_auth|_password)\s*=\s*(\S+)/gm)) {
    const value = m[3];
    if (/^\$\{?[A-Z_][A-Z0-9_]*\}?$/.test(value) || /^["']?\$\{/.test(value)) continue; // ${NPM_TOKEN}
    out.push({
      id: `registry.npmrc-token.${file}`,
      severity: "critical",
      confidence: "high",
      title: `${file} contains a registry ${m[2]} as plain text`,
      detail: `Found ${m[2]}=${maskSecret(value)}. Anyone with the repo can publish or install as you. Rotate it, then use \${NPM_TOKEN} in .npmrc and set the variable in CI.`,
      location: { file, line: lineOf(text, m.index ?? 0) },
    });
  }
  return out;
}

/** Lockfile download URLs, grouped per host. */
function scanLock(text: string, file: string): Finding[] {
  const hosts = new Map<string, { count: number; line: number; insecure: boolean }>();
  const gitDeps: { spec: string; line: number }[] = [];
  const urlRe = /"resolved"\s*:\s*"([^"]+)"|^\s+resolved\s+"?([^"\s]+)"?|tarball:\s*'?"?([^'"\s,}]+)/gm;
  for (const m of text.matchAll(urlRe)) {
    const url = m[1] ?? m[2] ?? m[3];
    // Line numbers only for flagged entries: lineOf scans from the start,
    // and lockfiles can have thousands of normal entries.
    if (/^(git\+|git:|github:|ssh:)/.test(url) || /codeload\.github\.com|github\.com\/.+\/tar(ball)?\//.test(url)) {
      gitDeps.push({ spec: url.replace(/#.*$/, "#..."), line: gitDeps.length === 0 ? lineOf(text, m.index ?? 0) : 0 });
      continue;
    }
    if (url.startsWith(`https://${NPM}/`) || url.startsWith(`https://${YARN}/`)) continue;
    const host = hostOf(url);
    if (!host || host === NPM || host === YARN) continue;
    const h = hosts.get(host) ?? { count: 0, line: lineOf(text, m.index ?? 0), insecure: false };
    h.count++;
    if (url.startsWith("http://")) h.insecure = true;
    hosts.set(host, h);
  }
  const out: Finding[] = [];
  for (const [host, h] of hosts) {
    const base = registryFinding(file, h.line, `${h.insecure ? "http" : "https"}://${host}/`, `${file}`);
    if (!base) continue;
    out.push({ ...base, title: `${base.title}: ${h.count} package(s)` });
  }
  if (gitDeps.length > 0) {
    out.push({
      id: `registry.git-dependency.${file}`,
      severity: "medium",
      confidence: "high",
      title: `${file} installs ${gitDeps.length} package(s) straight from git`,
      detail: `For example ${gitDeps.slice(0, 3).map((g) => g.spec).join(", ")}. Git dependencies skip the registry's version history: whoever controls that repo (or a moved tag) decides what installs. Pin to a full commit hash, or publish to a registry.`,
      location: { file, line: gitDeps[0].line },
    });
  }
  return out;
}

// npm runs these on every machine that installs the package, before anyone
// has looked at it. ("prepare" only runs for git installs and local dev.)
const INSTALL_HOOKS = ["preinstall", "install", "postinstall"] as const;
// Fetching or decoding something at install time: the script can change
// after review, or hide what it runs.
const FETCHES = /\b(curl|wget|Invoke-WebRequest|iwr|Invoke-Expression|iex)\b|https?:\/\/|\bbase64\b|\beval\s*\(|\|\s*(ba|z)?sh\b/i;
const FIXTURE_PATH = /(^|\/)(test|tests|__tests__|fixtures?|__fixtures__|examples?)\//i;

function installScriptFindings(pkg: Record<string, unknown>, text: string, file: string): Finding[] {
  if (pkg.private === true || FIXTURE_PATH.test(file)) return [];
  const scripts = pkg.scripts as Record<string, unknown> | undefined;
  const out: Finding[] = [];
  for (const hook of INSTALL_HOOKS) {
    const cmd = scripts?.[hook];
    if (typeof cmd !== "string" || !cmd.trim()) continue;
    const fetches = FETCHES.test(cmd);
    const shown = cmd.length > 200 ? cmd.slice(0, 200) + "..." : cmd;
    out.push({
      id: `registry.install-script.${file}.${hook}`,
      severity: fetches ? "medium" : "low",
      confidence: "high",
      title: fetches
        ? `${file} runs a "${hook}" script that downloads or decodes something at install time`
        : `${file} runs a "${hook}" script on every install`,
      detail: `npm runs \`${shown}\` on the machine of everyone who installs this package, before they've looked at it. ${
        fetches
          ? "It fetches from the network or decodes content, so what runs can differ from what's in the repo."
          : "Most are harmless (building a native module, a setup message), but read what it does."
      } Installing with --ignore-scripts skips it.`,
      location: { file, line: lineOf(text, Math.max(0, text.indexOf(`"${hook}"`))) },
    });
  }
  return out;
}

function scanPackageJson(text: string, file: string): Finding[] {
  let pkg: Record<string, unknown>;
  try {
    pkg = JSON.parse(text);
  } catch {
    return [];
  }
  const hooks = installScriptFindings(pkg, text, file);
  const risky: string[] = [];
  for (const field of ["dependencies", "optionalDependencies", "peerDependencies"]) {
    const deps = pkg[field] as Record<string, string> | undefined;
    for (const [name, spec] of Object.entries(deps ?? {})) {
      if (typeof spec !== "string") continue;
      if (/^(git\+|git:|github:|gitlab:|bitbucket:|https?:\/\/)/.test(spec) || /^[\w.-]+\/[\w.-]+(#.*)?$/.test(spec)) risky.push(`${name} (${spec.replace(/#.*/, "#...")})`);
    }
  }
  if (risky.length === 0) return hooks;
  return [
    ...hooks,
    {
      id: `registry.url-dependency.${file}`,
      severity: "medium",
      confidence: "high",
      title: `${file} depends on ${risky.length} package(s) by git or URL instead of a version`,
      detail: `${risky.slice(0, 5).join(", ")}${risky.length > 5 ? ", ..." : ""}. These install whatever that repo or URL serves at install time, with no registry version history. Pin a full commit hash or use a published version.`,
      location: { file, line: lineOf(text, text.indexOf(`"${risky[0].split(" ")[0]}"`)) },
    },
  ];
}

function scanPython(text: string, file: string): Finding[] {
  const out: Finding[] = [];
  for (const m of text.matchAll(/^\s*(--extra-index-url|--index-url|-i|extra-index-url|index-url)\s*[= ]\s*(\S+)/gm)) {
    const extra = m[1].includes("extra");
    const host = hostOf(m[2]) ?? m[2];
    if (!extra && host === "pypi.org") continue;
    const wellKnown = WELL_KNOWN_PY.test(host);
    out.push({
      id: `registry.${extra ? "pip-extra-index" : "pip-index"}.${file}.${host}`,
      severity: extra && !wellKnown ? "high" : "medium",
      confidence: "high",
      title: extra ? `${file} adds a second package index with --extra-index-url (${host})` : `${file} installs from a custom package index (${host})`,
      detail: extra
        ? `pip checks BOTH indexes and installs whichever has the higher version. If a package name on ${host} isn't also claimed on PyPI, anyone can publish one there with a higher version and it gets installed instead (dependency confusion).${wellKnown ? " This exact setup is how PyTorch nightly users got a malicious \"torchtriton\" package in 2022, even though the extra index itself is legitimate." : ""} Pin versions with hashes (--require-hashes), or use one index that proxies both.`
        : `Packages come from ${host} instead of PyPI. Make sure you trust whoever runs it.${m[2].startsWith("http://") ? " It also uses plain http, so install traffic can be tampered with." : ""}`,
      location: { file, line: lineOf(text, m.index ?? 0) },
    });
  }
  const gits = [...text.matchAll(/^\s*(?:[\w.-]+\s*@\s*)?(git\+\S+|https?:\/\/\S+\.(?:zip|tar\.gz|whl))/gm)];
  if (gits.length > 0) {
    out.push({
      id: `registry.pip-url-dependency.${file}`,
      severity: "medium",
      confidence: "high",
      title: `${file} installs ${gits.length} package(s) from git or a URL`,
      detail: `For example ${gits.slice(0, 3).map((g) => g[1].replace(/@[0-9a-f]{7,}$/, "@<hash>")).join(", ")}. Pin to a full commit hash and prefer published releases.`,
      location: { file, line: lineOf(text, gits[0].index ?? 0) },
    });
  }
  return out;
}

export async function checkPackageSources(repoPath: string): Promise<Finding[]> {
  const walk = await walkRepo(repoPath, (n) => FILES.has(n) || isRequirements(n));
  const findings: Finding[] = [];
  for (const abs of walk.files) {
    let text: string;
    try {
      text = await readFile(abs, "utf-8");
    } catch {
      continue;
    }
    const file = toRelPosix(repoPath, abs);
    const name = path.basename(abs);
    if (name === ".npmrc") findings.push(...(await scanNpmrc(text, file)));
    else if (name === "package.json") findings.push(...scanPackageJson(text, file));
    else if (name === "pip.conf" || isRequirements(name)) findings.push(...scanPython(text, file));
    else findings.push(...scanLock(text, file));
  }
  findings.push(...walkLimitFindings("registry", "Package-source check", repoPath, walk));
  return findings;
}
