// The generic "credential-sounding name = string" check: less noise, without
// hiding anything that could be real.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanTextForSecrets } from "../dist/checks/secretCheck.js";

const generic = (code, rel = "src/a.js") => scanTextForSecrets(code, rel).findings.filter((f) => f.id.startsWith("secret.generic.")).map((f) => f.severity);

test("secrets: code between two joined strings isn't a credential", () => {
  assert.deepEqual(generic('const u = "/api?token=" + encodeURIComponent(token) + "&x=1";'), []);
  assert.deepEqual(generic('u="/api?token="+encodeURIComponent(t)+"&x=1";'), []);
});

test("secrets: a real value is still found, also after a joined string or starting with +", () => {
  assert.deepEqual(generic('const token = "q8Zr+41xLmPw99Tz";'), ["medium"]);
  assert.deepEqual(generic('const token = "+q8Zr41xLmPw99Tz/aa";'), ["medium"]);
  assert.deepEqual(generic('apiKey="+ abcdefghijklmnop"'), ["medium"]);
  assert.deepEqual(generic('token="+abcDEF0123456789=";'), ["medium"]);
  assert.deepEqual(generic('f("?token=" + encodeURIComponent(t) + "&"); const secret = "q8Zr41xLmPw99Tz";'), ["medium"]);
});

test("secrets: test files are low, not hidden; passphrases and sentences stay medium", () => {
  assert.deepEqual(generic('const token = "q8Zr41xLmPw99Tz";', "tests/a.mjs"), ["low"]);
  assert.deepEqual(generic('const password = "Correct horse battery staple";'), ["medium"]);
  assert.deepEqual(generic('const password = "correct horse battery staple";'), ["medium"]);
  assert.deepEqual(generic('const password = "Tr0ub4dor and three words";'), ["medium"]);
});

// 0.6.0: dozens of test-file guesses buried everything else (26 in context7).
test("secrets: 3+ test-file guesses become one finding; real-file and known keys are never grouped", async () => {
  const { groupTestFileGuesses } = await import("../dist/checks/secretCheck.js");
  const g = (file, line, severity = "low") => ({ id: `secret.generic.${file}.${line}`, severity, title: "", detail: "", location: { file, line } });
  const known = { id: "secret.known.aws.t.js.abc", severity: "medium", title: "", detail: "", location: { file: "test/a.js", line: 1 } };
  const two = [g("test/a.js", 1), g("test/b.js", 2), known];
  assert.deepEqual(groupTestFileGuesses(two), two, "two guesses stay separate");
  const many = [g("test/a.js", 1), g("test/a.js", 5), g("test/b.js", 2), g("src/real.js", 9, "medium"), known];
  const out = groupTestFileGuesses(many);
  assert.deepEqual(out.map((f) => f.id).sort(), ["secret.generic.src/real.js.9", "secret.generic.test-files", "secret.known.aws.t.js.abc"]);
  const grouped = out.find((f) => f.id === "secret.generic.test-files");
  assert.equal(grouped.severity, "low");
  assert.match(grouped.title, /^3 possible credentials in 2 test file\(s\)/);
  assert.match(grouped.detail, /test\/a\.js:1, test\/a\.js:5, test\/b\.js:2/);
});
