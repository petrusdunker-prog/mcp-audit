// Python MCP tools (@mcp.tool functions): tool input followed to a shell,
// file paths and outbound requests, line by line. Fixtures are read as text.
import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkToolFlows } from "../dist/checks/toolFlowCheck.js";

const fx = (n) => path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "test-fixtures", "python-flows", n);
const flows = (fs) => fs.filter((f) => /^toolflow\.(command-injection|path-traversal|ssrf)\./.test(f.id));
const tool = (f) => f.title.match(/Tool "([^"]+)"/)?.[1];

test("python flows: every vulnerable tool is flagged, with Python fix advice", async () => {
  const fs = flows(await checkToolFlows(fx("vulnerable")));
  const byTool = {};
  for (const f of fs) (byTool[tool(f)] ??= []).push(f);
  assert.deepEqual(Object.keys(byTool).sort(), ["archive", "calc", "clean", "download", "fetch_status", "git_status", "read_doc"], fs.map((f) => f.title).join(" | "));
  assert.equal(byTool.archive[0].severity, "critical", "f-string into run(..., shell=True)");
  assert.match(byTool.archive[0].title, /run\(\.\.\., shell=True\)/);
  assert.match(byTool.git_status[0].detail, /through the helper _git\(\)/);
  assert.match(byTool.read_doc[0].title, /reads files at a path from its input \(Path\.read_text/);
  assert.match(byTool.clean[0].title, /writes or deletes files .*shutil\.rmtree/);
  assert.equal(byTool.clean[0].severity, "critical");
  assert.match(byTool.fetch_status[0].title, /fetches a URL whose host comes from its input/);
  assert.match(byTool.calc[0].title, /eval\(\.\.\.\)/);
  assert.match(byTool.archive[0].detail, /subprocess\.run\(\[\.\.\.\], shell=False\)/, "Python advice, not execFile");
  for (const f of fs) {
    assert.equal(f.location.file, "server.py");
    assert.ok(f.location.line > 0);
  }
});

test("python flows: the fixed versions raise nothing critical/high", async () => {
  const fs = flows(await checkToolFlows(fx("fixed")));
  const bad = fs.filter((f) => f.severity === "critical" || f.severity === "high");
  assert.deepEqual(bad.map((f) => f.title), []);
  // The contained read is still mentioned, lowered (a check was found).
  for (const f of fs) assert.equal(f.confidence, "low", f.title);
});

test("python flows: the summary counts Python files and no longer says they weren't analysed", async () => {
  const all = await checkToolFlows(fx("vulnerable"));
  assert.ok(!all.some((f) => f.id === "toolflow.python-not-analysed"));
  assert.match(all.find((f) => f.id === "toolflow.summary").title, /1 Python and/);
});

test("python flows: odd signatures don't crash; typed params and fixed hosts via a variable are clean", async () => {
  const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
  const os = await import("node:os");
  const dir = await mkdtemp(path.join(os.tmpdir(), "mcp-audit-py-sig-"));
  try {
    await writeFile(path.join(dir, "server.py"), [
      "import httpx, subprocess",
      "from typing import Annotated, Literal",
      "from pydantic import Field",
      "from mcp.server.fastmcp import FastMCP",
      "mcp = FastMCP('x')",
      "REPO = 'acme/widgets'",
      "",
      "@mcp.tool()",
      'def get_biofile() -> Annotated[dict, Field(description="data")]:',
      '    """A no-argument tool whose return type has brackets."""',
      "    return {}",
      "",
      "@mcp.tool()",
      "def read(number: Annotated[int, Field(ge=1)], mode: Literal['a', 'b'] = 'a') -> dict:",
      '    """Typed params can only be numbers or fixed values."""',
      "    base = f'https://api.github.com/repos/{REPO}/issues/{number}'",
      "    subprocess.run(f'echo {mode}', shell=True)",
      "    with httpx.Client() as client:",
      "        return client.get(f'{base}/comments').json()",
      "",
      "@mcp.tool()",
      "def lookup(name: str) -> dict:",
      '    """A str param through a fixed-host variable: not SSRF."""',
      "    url = 'https://api.example.com/users/' + name",
      "    return httpx.get(url).json()",
      "",
      "@mcp.tool()",
      "def probe(host: str) -> str:",
      '    """A str param choosing the host: SSRF."""',
      "    target = f'http://{host}/health'",
      "    return httpx.get(target).text",
    ].join("\n"));
    const all = await checkToolFlows(dir);
    assert.ok(!all.some((f) => f.id === "toolflow.analysis-failed"), "no analysis failure");
    assert.deepEqual(flows(all).map((f) => tool(f)), ["probe"], flows(all).map((f) => f.title).join(" | "));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
