import io
import json
import os
import posixpath
import re
import time
import zipfile
from urllib.parse import unquote, urljoin, urlparse

import httpx
from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

BRIDGE_SECRET = os.environ["BRIDGE_SECRET"]
PANEL_URL = os.environ.get("PINGLESS_URL", "https://dash.pingless.org").rstrip("/")
API_KEY = os.environ["PINGLESS_API_KEY"]
SERVER_ID = os.environ["PINGLESS_SERVER_ID"]

MODRINTH_HEADERS = {"User-Agent": "KestrenServerManager/2.2.5 (FastMCP)"}
MAX_PLUGIN_MB = 75
MAX_PLUGIN_BYTES = MAX_PLUGIN_MB * 1024 * 1024  # 75 MB
MAX_ZIP_ENTRIES = 35000
MAX_DESCRIPTOR_BYTES = 1 * 1024 * 1024  # 1 MB
MAX_COMMAND_LENGTH = 512
MAX_REDIRECTS = 5

ALLOWED_PLUGIN_HOSTS = {
    "cdn.modrinth.com",
    "hangarcdn.papermc.io",
    "hangar.papermc.io",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
    "download.geysermc.org",
}

DANGEROUS_CONSOLE_COMMANDS = {
    "stop",
    "restart",
    "end",
    "shutdown",
    "kill",
    "op",
    "deop",
}

SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._ -]+$")
SAFE_UUID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")

mcp = FastMCP(
    name="Kestren Server Manager",
    instructions=(
        "You are the administrator for the Kestren Paper Minecraft server on Pingless v2 (Calagopus). "
        "Always call read_file before editing any existing config so you preserve YAML formatting and keys. "
        "When calling write_file, always send the complete, valid file content. "
        "Before installing a plugin, check Paper compatibility and resolved dependencies via get_modrinth_plugin_details. "
        "Destructive or state-changing actions (delete_files, delete_backup, restore_backup, stop/restart/kill, "
        "dangerous console commands, creating allocations, or overwriting an existing plugin) require confirm=True—"
        "always ask the user first before passing confirm=True."
    ),
)


# --- Internal Helpers & Validators ---


def api_headers(content_type: str = "application/json") -> dict:
    return {
        "Authorization": f"Bearer {API_KEY}",
        "Accept": "application/json",
        "Content-Type": content_type,
    }


def server_url(endpoint: str) -> str:
    return f"{PANEL_URL}/api/client/servers/{SERVER_ID}/{endpoint.lstrip('/')}"


def check_response(r: httpx.Response) -> str:
    if r.is_error:
        raise RuntimeError(f"Pingless API error {r.status_code}: {r.text[:400]}")
    return r.text


def validate_safe_path(path: str) -> str:
    if not path or "\x00" in path or "\\" in path or "%" in path:
        raise ValueError("Invalid path (percent-encoding, backslashes, and NUL bytes are not allowed).")
    if any(seg == ".." for seg in path.split("/")):
        raise ValueError("Path traversal ('..') is explicitly forbidden.")
    cleaned = posixpath.normpath("/" + path.lstrip("/"))
    return "/" if cleaned == "." else cleaned


def validate_safe_filename(name: str, require_jar: bool = False) -> str:
    if not name or "/" in name or "\\" in name or ".." in name or "\x00" in name or "%" in name:
        raise ValueError(f"Unsafe filename: '{name}'")
    if name in {".", ".."} or not SAFE_FILENAME_RE.match(name):
        raise ValueError(f"Unsafe filename: '{name}'")
    if require_jar and not name.lower().endswith(".jar"):
        raise ValueError("Plugin filename must end with .jar")
    return name


def validate_relative_name(name: str) -> str:
    """Validate a filename or relative subpath (no '..', no leading '/', no backslashes, no percent-encoding)."""
    if not name or "\\" in name or "\x00" in name or "%" in name or name.startswith("/"):
        raise ValueError(f"Unsafe relative target: '{name}'")
    parts = [p for p in name.split("/") if p != ""]
    if not parts or any(p in {".", ".."} or not SAFE_FILENAME_RE.match(p) for p in parts):
        raise ValueError(f"Unsafe relative target: '{name}'")
    return "/".join(parts)


def validate_uuid(value: str) -> str:
    if not value or not SAFE_UUID_RE.match(value):
        raise ValueError(f"Invalid backup UUID: '{value}'")
    return value


def validate_plugin_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError("Only HTTPS URLs are allowed for plugin downloads.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing embedded username/password credentials are not allowed.")
    if parsed.port not in (None, 443):
        raise ValueError(f"Non-standard port '{parsed.port}' is not allowed; only HTTPS port 443 is permitted.")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_PLUGIN_HOSTS:
        raise ValueError(
            f"Host '{host}' is not in ALLOWED_PLUGIN_HOSTS: {sorted(ALLOWED_PLUGIN_HOSTS)}"
        )
    return url


def _extract_file_entries(payload: dict) -> list[dict]:
    """Parse both Pingless v2 (Calagopus entries.data) and Pterodactyl (data[].attributes) file lists."""
    raw_items = []
    entries = payload.get("entries")
    if isinstance(entries, dict) and isinstance(entries.get("data"), list):
        raw_items = entries["data"]
    elif isinstance(entries, list):
        raw_items = entries
    elif isinstance(payload.get("data"), list):
        raw_items = payload["data"]

    normalized = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else item
        name = attrs.get("name", "")
        if not name:
            continue
        if "file" in attrs or "directory" in attrs:
            is_dir = bool(attrs.get("directory", False))
            is_file = bool(attrs.get("file", not is_dir))
        else:
            is_file = bool(attrs.get("is_file", True))
            is_dir = not is_file
        normalized.append(
            {
                "name": name,
                "is_file": is_file,
                "is_dir": is_dir,
                "size": int(attrs.get("size", 0) or 0),
            }
        )
    return normalized


def secure_download_plugin(url: str) -> bytes:
    """Download a plugin over HTTPS (port 443, no creds) with redirect host allowlisting and a 75 MB streaming cap."""
    current_url = validate_plugin_url(url)
    with httpx.Client(headers=MODRINTH_HEADERS, follow_redirects=False, timeout=120) as client:
        for _ in range(MAX_REDIRECTS + 1):
            with client.stream("GET", current_url) as r:
                if r.status_code in {301, 302, 303, 307, 308}:
                    loc = r.headers.get("location")
                    if not loc:
                        raise RuntimeError("Redirect response missing Location header.")
                    current_url = validate_plugin_url(urljoin(current_url, loc))
                    continue

                if r.is_error:
                    raise RuntimeError(f"Download failed with HTTP {r.status_code} from {current_url}")

                ctype = (r.headers.get("content-type") or "").lower()
                if "text/html" in ctype:
                    raise ValueError("URL returned an HTML page instead of a .jar file.")

                clen = r.headers.get("content-length")
                if clen and clen.isdigit() and int(clen) > MAX_PLUGIN_BYTES:
                    raise ValueError(f"File exceeds {MAX_PLUGIN_MB} MB limit ({int(clen)} bytes).")

                buf = bytearray()
                for chunk in r.iter_bytes(chunk_size=65536):
                    buf.extend(chunk)
                    if len(buf) > MAX_PLUGIN_BYTES:
                        raise ValueError(f"Download aborted: exceeded {MAX_PLUGIN_MB} MB size limit.")
                return bytes(buf)

    raise RuntimeError("Too many redirects while downloading plugin.")


def inspect_plugin_jar(data: bytes) -> dict:
    """Validate ZIP/JAR safety (entry count, descriptor size) and extract Paper/Spigot plugin metadata."""
    bio = io.BytesIO(data)
    if not zipfile.is_zipfile(bio):
        raise ValueError("Downloaded file is not a valid ZIP/JAR archive.")

    with zipfile.ZipFile(bio, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise ValueError(f"Archive rejected: {len(infos)} entries exceeds limit of {MAX_ZIP_ENTRIES}.")

        info_map = {i.filename: i for i in infos}
        descriptor_name = None
        if "paper-plugin.yml" in info_map:
            descriptor_name = "paper-plugin.yml"
        elif "plugin.yml" in info_map:
            descriptor_name = "plugin.yml"
        else:
            raise ValueError("Archive is missing plugin.yml and paper-plugin.yml (not a Paper/Spigot plugin).")

        desc_info = info_map[descriptor_name]
        if desc_info.file_size > MAX_DESCRIPTOR_BYTES:
            raise ValueError(f"{descriptor_name} exceeds 1 MB limit ({desc_info.file_size} bytes).")

        raw_yml = zf.read(descriptor_name).decode("utf-8", errors="replace")
        summary = {
            "descriptor": descriptor_name,
            "entry_count": len(infos),
            "size_bytes": len(data),
        }
        for line in raw_yml.splitlines():
            stripped = line.strip()
            for key in ("name:", "version:", "api-version:", "main:", "depend:", "softdepend:"):
                if stripped.lower().startswith(key):
                    k = key.rstrip(":")
                    if k not in summary:
                        summary[k] = stripped.split(":", 1)[1].strip()
        return summary


def _fetch_latest_log_text() -> str:
    r = httpx.get(
        server_url("files/contents"),
        params={"file": "/logs/latest.log"},
        headers=api_headers(),
        timeout=25,
    )
    return check_response(r)


def _run_console_and_capture(command: str, timeout: float = 5.0) -> str:
    """Snapshot /logs/latest.log before running a read-only command, then poll for newly appended output."""
    before_text = _fetch_latest_log_text()
    before_len = len(before_text)

    r = httpx.post(server_url("command"), json={"command": command}, headers=api_headers(), timeout=20)
    check_response(r)

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(0.5)
        after_text = _fetch_latest_log_text()
        if after_text.startswith(before_text):
            delta = after_text[before_len:].strip()
            if delta:
                return delta
        elif len(after_text) < before_len and after_text.strip():
            # Log file rotated mid-command
            return after_text[-2000:].strip()

    return f"No new log output appeared within {timeout}s after running '{command}' (server may be offline)."


@mcp.custom_route("/health", methods=["GET"])
async def health(request: Request):
    return JSONResponse({"status": "ok"})


# --- Server Monitoring & Diagnostics ---


@mcp.tool()
def get_server_info() -> str:
    """Get server metadata, memory/disk/CPU limits, egg info, and network port allocations."""
    r = httpx.get(f"{PANEL_URL}/api/client/servers/{SERVER_ID}", headers=api_headers(), timeout=20)
    return check_response(r)


@mcp.tool()
def get_server_status() -> str:
    """Get a concise summary of server state (online/offline), CPU, RAM, disk usage, and uptime."""
    r = httpx.get(server_url("resources"), headers=api_headers(), timeout=20)
    data = json.loads(check_response(r))
    attrs = data.get("attributes", data)
    res = attrs.get("resources", attrs)
    state = (
        res.get("state")
        or res.get("current_state")
        or attrs.get("current_state")
        or attrs.get("state")
    )
    return json.dumps(
        {
            "state": state,
            "cpu_percent": res.get("cpu_absolute"),
            "memory_mb": round((res.get("memory_bytes", 0) or 0) / (1024 * 1024), 1),
            "disk_mb": round((res.get("disk_bytes", 0) or 0) / (1024 * 1024), 1),
            "uptime_seconds": round((res.get("uptime", 0) or 0) / 1000, 1),
        },
        indent=2,
    )


@mcp.tool()
def get_disk_usage() -> str:
    """Compare current disk usage against the server's allocated disk limit."""
    res_r = httpx.get(server_url("resources"), headers=api_headers(), timeout=20)
    info_r = httpx.get(f"{PANEL_URL}/api/client/servers/{SERVER_ID}", headers=api_headers(), timeout=20)
    res_root = json.loads(check_response(res_r))
    res_data = res_root.get("attributes", res_root).get("resources", res_root)
    info_root = json.loads(check_response(info_r))
    server_data = info_root.get("server") or info_root.get("attributes") or info_root
    limits = server_data.get("limits", {})
    used_mb = round((res_data.get("disk_bytes", 0) or 0) / (1024 * 1024), 1)
    limit_mb = limits.get("disk", 0)
    pct = round((used_mb / limit_mb) * 100, 1) if limit_mb else None
    return json.dumps({"used_mb": used_mb, "limit_mb": limit_mb, "percent_used": pct}, indent=2)


@mcp.tool()
def read_latest_log(lines: int = 120) -> str:
    """Read the last N lines (max 500) of /logs/latest.log."""
    all_lines = _fetch_latest_log_text().splitlines()
    return "\n".join(all_lines[-max(1, min(lines, 500)):])


@mcp.tool()
def get_tps() -> str:
    """Run 'tps' in console and return only the newly appended output from /logs/latest.log."""
    return _run_console_and_capture("tps", timeout=5.0)


@mcp.tool()
def get_player_list() -> str:
    """Run 'list' in console and return only the newly appended online player output from /logs/latest.log."""
    return _run_console_and_capture("list", timeout=5.0)


@mcp.tool()
def get_world_info() -> str:
    """Inspect world directories and world-related settings from /server.properties."""
    root_r = httpx.get(server_url("files/list"), params={"directory": "/"}, headers=api_headers(), timeout=20)
    entries = _extract_file_entries(json.loads(check_response(root_r)))
    worlds = [e["name"] for e in entries if e["is_dir"] and e["name"].startswith("world")]

    props_r = httpx.get(
        server_url("files/contents"), params={"file": "/server.properties"}, headers=api_headers(), timeout=20
    )
    props = {}
    wanted = {
        "level-name",
        "level-seed",
        "difficulty",
        "gamemode",
        "max-players",
        "view-distance",
        "simulation-distance",
    }
    for line in check_response(props_r).splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            if k.strip() in wanted:
                props[k.strip()] = v.strip()
    return json.dumps({"world_directories": worlds, "server_properties": props}, indent=2)


# --- Plugin Discovery, Verification & Installation ---


@mcp.tool()
def list_installed_plugins() -> str:
    """List installed plugin .jar files and plugin config folders inside /plugins."""
    r = httpx.get(server_url("files/list"), params={"directory": "/plugins"}, headers=api_headers(), timeout=20)
    entries = _extract_file_entries(json.loads(check_response(r)))
    jars = [
        {"name": e["name"], "size_kb": round(e["size"] / 1024, 1)}
        for e in entries
        if e["is_file"] and e["name"].lower().endswith(".jar")
    ]
    folders = [e["name"] for e in entries if e["is_dir"]]
    return json.dumps({"jars": jars, "config_folders": folders}, indent=2)


@mcp.tool()
def search_modrinth_plugins(query: str, mc_version: str = "", limit: int = 5) -> str:
    """Search Modrinth for Paper/Spigot plugins."""
    facets = [["project_type:plugin"], ["categories:paper", "categories:spigot", "categories:bukkit"]]
    if mc_version:
        facets.append([f"versions:{mc_version}"])
    r = httpx.get(
        "https://api.modrinth.com/v2/search",
        params={"query": query, "facets": json.dumps(facets), "limit": min(limit, 10)},
        headers=MODRINTH_HEADERS,
        timeout=20,
    )
    r.raise_for_status()
    hits = [
        {
            "slug": h["slug"],
            "title": h["title"],
            "description": h["description"],
            "downloads": h["downloads"],
            "latest_versions": h.get("versions", [])[-5:],
        }
        for h in r.json().get("hits", [])
    ]
    return json.dumps(hits, indent=2)


@mcp.tool()
def get_modrinth_plugin_details(project_slug: str, mc_version: str = "") -> str:
    """Get Paper/Spigot compatibility, release status, resolved dependencies (slug + title), and direct .jar URL."""
    params = {"loaders": json.dumps(["paper", "purpur", "spigot", "bukkit"])}
    if mc_version:
        params["game_versions"] = json.dumps([mc_version])
    r = httpx.get(
        f"https://api.modrinth.com/v2/project/{project_slug}/version",
        params=params,
        headers=MODRINTH_HEADERS,
        timeout=20,
    )
    r.raise_for_status()
    versions = r.json()
    if not versions:
        return f"No compatible Paper/Spigot version found for '{project_slug}' (mc_version='{mc_version}')."

    latest = versions[0]
    files = latest.get("files", [])
    primary = next((f for f in files if f.get("primary")), files[0] if files else None)
    if not primary:
        return f"No downloadable file found for '{project_slug}'."

    raw_deps = latest.get("dependencies", [])
    dep_ids = [d["project_id"] for d in raw_deps if d.get("project_id")]
    dep_lookup = {}
    if dep_ids:
        dep_resp = httpx.get(
            "https://api.modrinth.com/v2/projects",
            params={"ids": json.dumps(dep_ids)},
            headers=MODRINTH_HEADERS,
            timeout=20,
        )
        if dep_resp.is_success:
            for p in dep_resp.json():
                dep_lookup[p["id"]] = {"slug": p.get("slug"), "title": p.get("title")}

    resolved_deps = [
        {
            "dependency_type": d.get("dependency_type"),
            "project_id": d.get("project_id"),
            "slug": dep_lookup.get(d.get("project_id"), {}).get("slug"),
            "title": dep_lookup.get(d.get("project_id"), {}).get("title"),
            "version_id": d.get("version_id"),
        }
        for d in raw_deps
    ]

    return json.dumps(
        {
            "project": project_slug,
            "version_number": latest.get("version_number"),
            "version_type": latest.get("version_type"),
            "loaders": latest.get("loaders", []),
            "game_versions": latest.get("game_versions", []),
            "dependencies": resolved_deps,
            "filename": primary["filename"],
            "url": primary["url"],
            "size_bytes": primary.get("size"),
        },
        indent=2,
    )


@mcp.tool()
def verify_plugin_jar_url(url: str) -> str:
    """Securely download and inspect a plugin .jar from an approved HTTPS host without installing it."""
    data = secure_download_plugin(url)
    return json.dumps(inspect_plugin_jar(data), indent=2)


@mcp.tool()
def install_plugin_from_url(
    url: str,
    filename: str = "",
    overwrite: bool = False,
    confirm: bool = False,
) -> str:
    """Securely download, verify (plugin.yml/paper-plugin.yml, <=75 MB, approved HTTPS host), and upload a plugin .jar into /plugins. Overwriting requires overwrite=True AND confirm=True."""
    if not filename:
        raw_name = os.path.basename(unquote(urlparse(url).path))
        filename = raw_name if raw_name else "plugin.jar"
    filename = validate_safe_filename(filename, require_jar=True)

    existing_r = httpx.get(server_url("files/list"), params={"directory": "/plugins"}, headers=api_headers(), timeout=20)
    existing_names = {e["name"] for e in _extract_file_entries(json.loads(check_response(existing_r)))}
    if filename in existing_names and not (overwrite and confirm):
        return (
            f"Blocked: '/plugins/{filename}' already exists. "
            "Ask the user for confirmation and call again with overwrite=True and confirm=True."
        )

    jar_bytes = secure_download_plugin(url)
    meta = inspect_plugin_jar(jar_bytes)

    sign_resp = httpx.get(
        server_url("files/upload"),
        params={"directory": "/plugins"},
        headers=api_headers(),
        timeout=20,
    )
    sign_data = json.loads(check_response(sign_resp))
    upload_url = sign_data.get("url") or sign_data.get("attributes", {}).get("url")
    if not upload_url:
        raise RuntimeError(f"Signed upload response did not include a URL: {json.dumps(sign_data)[:300]}")

    up_resp = httpx.post(
        upload_url,
        files={"files": (filename, jar_bytes, "application/java-archive")},
        timeout=120,
    )
    check_response(up_resp)

    return json.dumps(
        {
            "status": "installed",
            "path": f"/plugins/{filename}",
            "plugin_metadata": meta,
            "next_step": "Restart the server to load the plugin.",
        },
        indent=2,
    )


# --- File Management ---


@mcp.tool()
def list_files(path: str = "/") -> str:
    """List files and folders in a server directory (e.g. '/' or '/plugins')."""
    safe_path = validate_safe_path(path)
    r = httpx.get(server_url("files/list"), params={"directory": safe_path}, headers=api_headers(), timeout=20)
    return check_response(r)


@mcp.tool()
def read_file(path: str) -> str:
    """Read a text or config file on the server (e.g. '/server.properties' or '/plugins/TAB/config.yml')."""
    safe_path = validate_safe_path(path)
    r = httpx.get(server_url("files/contents"), params={"file": safe_path}, headers=api_headers(), timeout=20)
    return check_response(r)


@mcp.tool()
def write_file(path: str, content: str) -> str:
    """Write or overwrite a file on the server with complete, valid content."""
    safe_path = validate_safe_path(path)
    r = httpx.post(
        server_url("files/write"),
        params={"file": safe_path},
        content=content.encode("utf-8"),
        headers=api_headers("text/plain"),
        timeout=25,
    )
    check_response(r)
    return f"Saved {safe_path}"


@mcp.tool()
def create_folder(directory: str, name: str) -> str:
    """Create a new folder inside a directory."""
    safe_dir = validate_safe_path(directory)
    safe_name = validate_safe_filename(name)
    r = httpx.post(
        server_url("files/create-folder"),
        json={"root": safe_dir, "name": safe_name},
        headers=api_headers(),
        timeout=20,
    )
    check_response(r)
    return f"Created folder {safe_dir.rstrip('/')}/{safe_name}"


@mcp.tool()
def delete_files(directory: str, files: list[str], confirm: bool = False) -> str:
    """Delete files/folders in a directory. Requires confirm=True after user approval."""
    safe_dir = validate_safe_path(directory)
    safe_files = [validate_safe_filename(f) for f in files]
    if not safe_files:
        raise ValueError("files list cannot be empty.")
    if not confirm:
        return f"Confirmation required: refusing to delete {safe_files} from '{safe_dir}' without confirm=True."
    r = httpx.post(
        server_url("files/delete"),
        json={"root": safe_dir, "files": safe_files},
        headers=api_headers(),
        timeout=25,
    )
    check_response(r)
    return f"Deleted {safe_files} from {safe_dir}"


@mcp.tool()
def rename_file(directory: str, old_name: str, new_name: str) -> str:
    """Rename or move a file/folder inside a directory (no '..' traversal allowed)."""
    safe_dir = validate_safe_path(directory)
    safe_old = validate_relative_name(old_name)
    safe_new = validate_relative_name(new_name)
    r = httpx.put(
        server_url("files/rename"),
        json={"root": safe_dir, "files": [{"from": safe_old, "to": safe_new}]},
        headers=api_headers(),
        timeout=20,
    )
    check_response(r)
    return f"Renamed {safe_old} to {safe_new} in {safe_dir}"


@mcp.tool()
def compress_files(directory: str, files: list[str]) -> str:
    """Compress files or folders into a .tar.gz archive."""
    safe_dir = validate_safe_path(directory)
    safe_files = [validate_safe_filename(f) for f in files]
    r = httpx.post(
        server_url("files/compress"),
        json={"root": safe_dir, "files": safe_files},
        headers=api_headers(),
        timeout=60,
    )
    return check_response(r)


@mcp.tool()
def decompress_file(directory: str, filename: str) -> str:
    """Extract a .zip or .tar.gz archive inside a directory."""
    safe_dir = validate_safe_path(directory)
    safe_name = validate_safe_filename(filename)
    r = httpx.post(
        server_url("files/decompress"),
        json={"root": safe_dir, "file": safe_name},
        headers=api_headers(),
        timeout=60,
    )
    check_response(r)
    return f"Decompressed {safe_name} in {safe_dir}"


# --- Network Allocations ---


@mcp.tool()
def create_allocation(confirm: bool = False) -> str:
    """
    Assign the next available network allocation to this server.
    Requires allocations.create permission and User Self Assign
    enabled in the server's egg configuration.
    Requires confirm=True after the user requests the allocation.
    """
    if not confirm:
        return (
            "Confirmation required: call create_allocation(confirm=True) "
            "only after the user has approved creating an allocation."
        )

    # Check current allocation capacity before making the request.
    info_r = httpx.get(
        f"{PANEL_URL}/api/client/servers/{SERVER_ID}",
        headers=api_headers(),
        timeout=20,
    )
    info = json.loads(check_response(info_r))

    server_data = info.get("server") or info.get("attributes") or info
    limits = server_data.get("feature_limits", {})
    allocation_limit = limits.get("allocations")

    allocation_r = httpx.get(
        server_url("allocations"),
        headers=api_headers(),
        timeout=20,
    )
    allocation_data = json.loads(check_response(allocation_r))

    alloc_wrapper = allocation_data.get("allocations")
    if isinstance(alloc_wrapper, dict) and isinstance(alloc_wrapper.get("data"), list):
        current_allocations = alloc_wrapper["data"]
    elif isinstance(alloc_wrapper, list):
        current_allocations = alloc_wrapper
    else:
        current_allocations = allocation_data.get("data", [])
    current_count = len(current_allocations)

    if allocation_limit is not None and current_count >= allocation_limit:
        return json.dumps({
            "status": "blocked",
            "reason": "Server allocation limit reached.",
            "current_allocations": current_count,
            "allocation_limit": allocation_limit,
        }, indent=2)

    # Calagopus automatically selects a free allocation from the
    # configured self-assignment range. No port is supplied here.
    create_r = httpx.post(
        server_url("allocations"),
        headers=api_headers(),
        timeout=20,
    )
    check_response(create_r)

    result = create_r.json() if create_r.content else {}

    return json.dumps({
        "status": "allocation_requested",
        "result": result,
        "note": (
            "Check the returned allocation details. "
            "The API selects the port automatically; it does not "
            "guarantee port 19132."
        ),
    }, indent=2)


# --- Backups, Console & Power ---


@mcp.tool()
def list_backups() -> str:
    """List existing server backups."""
    r = httpx.get(server_url("backups"), headers=api_headers(), timeout=20)
    return check_response(r)


@mcp.tool()
def create_backup(name: str = "") -> str:
    """Create a new server backup (optional name, e.g. 'before-plugin-install')."""
    payload = {"name": name} if name else {}
    r = httpx.post(server_url("backups"), json=payload, headers=api_headers(), timeout=30)
    return check_response(r)


@mcp.tool()
def restore_backup(backup_uuid: str, truncate: bool = False, confirm: bool = False) -> str:
    """Restore a backup by UUID. Requires confirm=True after user approval."""
    safe_uuid = validate_uuid(backup_uuid)
    if not confirm:
        return f"Confirmation required: refusing to restore backup '{safe_uuid}' (truncate={truncate}) without confirm=True."
    r = httpx.post(
        server_url(f"backups/{safe_uuid}/restore"),
        json={"truncate": truncate},
        headers=api_headers(),
        timeout=30,
    )
    check_response(r)
    return f"Restore triggered for backup {safe_uuid} (truncate={truncate})."


@mcp.tool()
def delete_backup(backup_uuid: str, confirm: bool = False) -> str:
    """Delete a backup by UUID. Requires confirm=True after user approval."""
    safe_uuid = validate_uuid(backup_uuid)
    if not confirm:
        return f"Confirmation required: refusing to delete backup '{safe_uuid}' without confirm=True."
    r = httpx.delete(server_url(f"backups/{safe_uuid}"), headers=api_headers(), timeout=20)
    check_response(r)
    return f"Deleted backup {safe_uuid}."


@mcp.tool()
def send_command(command: str, confirm: bool = False) -> str:
    """Run a Minecraft console command without a leading slash. Rejects newlines/NUL and requires confirm=True for dangerous commands."""
    if not command or any(ch in command for ch in ("\r", "\n", "\x00")):
        raise ValueError("Command cannot be empty or contain newline/NUL characters.")
    cleaned = command.strip().lstrip("/")
    if not cleaned:
        raise ValueError("Command cannot be empty.")
    if len(cleaned) > MAX_COMMAND_LENGTH:
        raise ValueError(f"Command exceeds maximum length of {MAX_COMMAND_LENGTH} characters.")
    base_cmd = cleaned.split()[0].lower().split(":")[-1]
    if base_cmd in DANGEROUS_CONSOLE_COMMANDS and not confirm:
        return (
            f"Confirmation required: '{base_cmd}' is a protected command. "
            "Use send_power for server power actions or ask the user and call again with confirm=True."
        )
    r = httpx.post(server_url("command"), json={"command": cleaned}, headers=api_headers(), timeout=20)
    check_response(r)
    return f"Command sent: {cleaned}"


@mcp.tool()
def send_power(signal: str, confirm: bool = False) -> str:
    """Change server power state: 'start', 'stop', 'restart', or 'kill'. Destructive signals require confirm=True."""
    if signal not in {"start", "stop", "restart", "kill"}:
        raise ValueError("signal must be one of: start, stop, restart, kill")
    if signal in {"stop", "restart", "kill"} and not confirm:
        return f"Confirmation required: refusing to send '{signal}' without confirm=True."
    r = httpx.post(server_url("power"), json={"signal": signal}, headers=api_headers(), timeout=20)
    check_response(r)
    return f"Power signal sent: {signal}"


app = mcp.http_app(path=f"/mcp/{BRIDGE_SECRET}", stateless_http=True)
