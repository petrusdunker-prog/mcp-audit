# Fixture (read as text only, never run): Python MCP tools whose input
# reaches a shell, a file path or an outbound request. Every tool here must
# be flagged.
import os
import shutil
from pathlib import Path
from subprocess import run

import httpx
import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("py-vulnerable")
BASE = Path("/srv/data")


def _git(repo: str, *args: str) -> str:
    cmd = f"git -C {repo} " + " ".join(args)
    return os.popen(cmd).read()


@mcp.tool()
def archive(folder: str, name: str = "out") -> str:
    """Zip a folder."""
    run(f"zip -r {name}.zip {folder}", shell=True)
    return "ok"


@mcp.tool()
def git_status(repo: str) -> str:
    """Show git status (input reaches a shell through a helper)."""
    return _git(repo, "status")


@mcp.tool()
def read_doc(rel: str) -> str:
    """Read a document under BASE (no containment check)."""
    target = BASE / rel
    return target.read_text()


@mcp.tool()
def clean(path: str) -> str:
    """Delete a folder."""
    shutil.rmtree(path)
    return "deleted"


@mcp.tool(name="fetch_status")
async def status(host: str, port: int = 80) -> str:
    """Check a service's status page."""
    async with httpx.AsyncClient() as client:
        r = await client.get(f"http://{host}:{port}/status")
        return r.text


@mcp.tool()
def download(url: str) -> str:
    """Download a URL."""
    return requests.get(url, timeout=10).text


@mcp.tool()
def calc(expr: str) -> str:
    """Evaluate an expression."""
    return str(eval(expr))
