# Fixture (read as text only, never run): the same tools written safely.
# Nothing here may be flagged critical or high.
import shlex
import subprocess
from pathlib import Path

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("py-fixed")
BASE = Path("/srv/data").resolve()
API = "https://status.example.com"


@mcp.tool()
def archive(folder: str, name: str = "out") -> str:
    """Zip a folder (argument list, no shell)."""
    subprocess.run(["zip", "-r", f"{name}.zip", folder], check=True)
    return "ok"


@mcp.tool()
def grep(term: str) -> str:
    """Search with the shell, input quoted."""
    out = subprocess.run(f"grep -rn {shlex.quote(term)} .", shell=True, capture_output=True, text=True)
    return out.stdout


@mcp.tool()
def head(lines: str) -> str:
    """First lines of the log; input converted to a number."""
    return subprocess.run(f"head -n {int(lines)} app.log", shell=True, capture_output=True, text=True).stdout


@mcp.tool()
def read_doc(rel: str) -> str:
    """Read a document under BASE, contained."""
    target = (BASE / rel).resolve()
    if not target.is_relative_to(BASE):
        raise ValueError("outside the data folder")
    return target.read_text()


@mcp.tool()
async def service_status(service: str) -> str:
    """Status of one service: the host is fixed, input only picks the path."""
    async with httpx.AsyncClient() as client:
        r = await client.get(f"https://status.example.com/services/{service}")
        return r.text


@mcp.tool()
def describe(topic: str) -> str:
    """Mentions the word topic in a plain string only."""
    message = "topic is not used in a command"
    subprocess.run(["echo", message])
    return message
