// Phase 13.5 step 4: where packages come from.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { checkPackageSources } from "../dist/checks/registryCheck.js";

async function withRepo(files, fn) {
  const dir = await mkdtemp(path.join(tmpdir(), "mcp-audit-sources-"));
  try {
    for (const [rel, text] of Object.entries(files)) {
      await mkdir(path.dirname(path.join(dir, rel)), { recursive: true });
      await writeFile(path.join(dir, rel), text);
    }
    return await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
const TOKEN = "npm_" + "Zq8vW2nLx9TbR4kJ7pQs3mYd6Hf1Gc5Ae0Bw";

test("package sources: each risky source is caught, values masked", async () => {
  await withRepo(
    {
      ".npmrc": `registry=http://packages.example.internal/\n@acme:registry=https://npm.pkg.github.com\n//registry.npmjs.org/:_authToken=${TOKEN}\n`,
      "package.json": JSON.stringify({ dependencies: { left: "^1.0.0", tool: "github:someone/tool", z: "git+https://example.com/z.git#main" } }),
      "package-lock.json": JSON.stringify({
        packages: {
          "node_modules/a": { resolved: "https://registry.npmjs.org/a/-/a-1.0.0.tgz" },
          "node_modules/b": { resolved: "https://mirror.example.com/b/-/b-1.0.0.tgz" },
          "node_modules/c": { resolved: "https://mirror.example.com/c/-/c-1.0.0.tgz" },
          "node_modules/d": { resolved: "git+ssh://git@github.com/x/d.git#abc" },
        },
      }, null, 2),
      "py/requirements.txt": "--extra-index-url https://pypi.example.com/simple\nrequests==2.32.0\ngit+https://github.com/x/y.git@main\n",
    },
    async (dir) => {
      const fs = await checkPackageSources(dir);
      const by = (p) => fs.filter((f) => f.id.startsWith(p));
      assert.equal(by("registry.insecure..npmrc").length, 1);
      assert.equal(by("registry.insecure..npmrc")[0].severity, "high");
      assert.equal(by("registry.custom..npmrc.npm.pkg.github.com")[0].severity, "low", "GitHub Packages is a known private registry");
      const tok = by("registry.npmrc-token")[0];
      assert.equal(tok.severity, "critical");
      assert.ok(!JSON.stringify(fs).includes(TOKEN.slice(4)), "token leaked");
      assert.match(by("registry.url-dependency.package.json")[0].title, /2 package/);
      assert.match(by("registry.custom.package-lock.json.mirror.example.com")[0].title, /2 package/);
      assert.equal(by("registry.git-dependency.package-lock.json").length, 1);
      assert.equal(by("registry.pip-extra-index")[0].severity, "high");
      assert.equal(by("registry.pip-url-dependency").length, 1);
    }
  );
});

test("package sources: a normal npm + PyPI project is clean", async () => {
  await withRepo(
    {
      ".npmrc": "save-exact=true\n//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n",
      "package.json": JSON.stringify({ dependencies: { a: "^1.0.0", b: "npm:c@2", w: "workspace:*", f: "file:../f" } }),
      "package-lock.json": JSON.stringify({ packages: { "node_modules/a": { resolved: "https://registry.npmjs.org/a/-/a-1.0.0.tgz" } } }),
      "yarn.lock": 'a@^1.0.0:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#abc"\n',
      "requirements.txt": "--index-url https://pypi.org/simple\nrequests==2.32.0\n",
    },
    async (dir) => assert.deepEqual((await checkPackageSources(dir)).map((f) => f.id), [])
  );
});

// 0.6.0: install scripts run on everyone's machine at `npm install` and were
// never mentioned.
test("package sources: install hooks are listed; fetching ones are MEDIUM; prepare, private and fixtures aren't", async () => {
  const pkg = (scripts, extra = {}) => JSON.stringify({ name: "x", version: "1.0.0", scripts, ...extra }, null, 2);
  await withRepo(
    {
      "package.json": pkg({ postinstall: "node scripts/setup.js", prepare: "npm run build" }),
      // (A literal "curl ... | sh" file gets blocked by Windows Defender, so use fetch.)
      "a/package.json": pkg({ preinstall: "node -e \"fetch('https://example.com/setup')\"" }),
      "b/package.json": pkg({ install: "echo aGk= | base64 -d > x.js && node x.js" }),
      "ws/package.json": pkg({ postinstall: "husky install" }, { private: true }),
      "test/fixture-pkg/package.json": pkg({ postinstall: "node -e \"fetch('https://example.com')\"" }),
    },
    async (dir) => {
      const f = (await checkPackageSources(dir)).filter((x) => x.id.startsWith("registry.install-script."));
      const by = Object.fromEntries(f.map((x) => [x.id, x.severity]));
      assert.deepEqual(by, {
        "registry.install-script.package.json.postinstall": "low",
        "registry.install-script.a/package.json.preinstall": "medium",
        "registry.install-script.b/package.json.install": "medium",
      });
      assert.match(f.find((x) => x.id.endsWith("package.json.postinstall")).detail, /node scripts\/setup\.js.*--ignore-scripts/);
    }
  );
});
