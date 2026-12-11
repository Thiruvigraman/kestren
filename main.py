import os
import httpx
from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

BRIDGE_SECRET = os.environ["BRIDGE_SECRET"]
PANEL_URL = os.environ.get("PINGLESS_URL", "https://dash.pingless.org").rstrip("/")
API_KEY = os.environ["PINGLESS_API_KEY"]
SERVER_ID = os.environ["PINGLESS_SERVER_ID"]

mcp = FastMCP(
    name="Kestren Server Manager",
    instructions=(
        "You manage the Kestren Paper Minecraft server. "
        "Always call read_file before editing any config so you preserve YAML formatting. "
        "When calling write_file, always send the complete file content. "
        "Never stop or kill the server unless explicitly asked."
    ),
    stateless_http=True,
)


def api_headers(content_type: str = "application/json"):
    return {
        "Authorization": f"Bearer {API_KEY}",
        "Accept": "application/json",
        "Content-Type": content_type,
    }


@mcp.custom_route("/health", methods=["GET"])
async def health(request: Request):
    return JSONResponse({"status": "ok"})


@mcp.tool()
def list_servers() -> str:
    """List servers on the Pingless account."""
    r = httpx.get(f"{PANEL_URL}/api/client/servers", headers=api_headers(), timeout=20)
    r.raise_for_status()
    return r.text


@mcp.tool()
def list_files(path: str = "/") -> str:
    """List files in a server directory (e.g. '/' or '/plugins')."""
    r = httpx.get(
        f"{PANEL_URL}/api/client/servers/{SERVER_ID}/files/list",
        params={"directory": path},
        headers=api_headers(),
        timeout=20,
    )
    r.raise_for_status()
    return r.text


@mcp.tool()
def read_file(path: str) -> str:
    """Read a file on the Minecraft server (e.g. '/server.properties' or '/plugins/TAB/config.yml')."""
    r = httpx.get(
        f"{PANEL_URL}/api/client/servers/{SERVER_ID}/files/contents",
        params={"file": path},
        headers=api_headers(),
        timeout=20,
    )
    r.raise_for_status()
    return r.text


@mcp.tool()
def write_file(path: str, content: str) -> str:
    """Write or overwrite a file on the Minecraft server with complete valid content."""
    r = httpx.post(
        f"{PANEL_URL}/api/client/servers/{SERVER_ID}/files/write",
        params={"file": path},
        content=content.encode("utf-8"),
        headers=api_headers("text/plain"),
        timeout=20,
    )
    r.raise_for_status()
    return f"Saved {path}"


@mcp.tool()
def send_command(command: str) -> str:
    """Send a console command to the Minecraft server (without leading slash, e.g. 'list' or 'tab reload')."""
    r = httpx.post(
        f"{PANEL_URL}/api/client/servers/{SERVER_ID}/command",
        json={"command": command},
        headers=api_headers(),
        timeout=20,
    )
    r.raise_for_status()
    return f"Command sent: {command}"


@mcp.tool()
def send_power(signal: str) -> str:
    """Change server power state: 'start', 'stop', 'restart', or 'kill'."""
    r = httpx.post(
        f"{PANEL_URL}/api/client/servers/{SERVER_ID}/power",
        json={"signal": signal},
        headers=api_headers(),
        timeout=20,
    )
    r.raise_for_status()
    return f"Power signal sent: {signal}"


app = mcp.http_app(path=f"/mcp/{BRIDGE_SECRET}")
