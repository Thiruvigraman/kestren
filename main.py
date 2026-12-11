import os
import httpx
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Kestren Pingless API Bridge")

BRIDGE_SECRET = os.environ["BRIDGE_SECRET"]
PANEL_URL = os.environ.get("PINGLESS_URL", "https://dash.pingless.org").rstrip("/")
API_KEY = os.environ["PINGLESS_API_KEY"]
SERVER_ID = os.environ["PINGLESS_SERVER_ID"]


class PathRequest(BaseModel):
    path: str = "/"


class WriteFileRequest(BaseModel):
    path: str
    content: str


class CommandRequest(BaseModel):
    command: str


class PowerRequest(BaseModel):
    signal: str  # "start", "stop", "restart", or "kill"


def verify_auth(authorization: str | None):
    if not authorization or authorization != f"Bearer {BRIDGE_SECRET}":
        raise HTTPException(status_code=401, detail="Unauthorized")


def api_headers(content_type: str = "application/json"):
    return {
        "Authorization": f"Bearer {API_KEY}",
        "Accept": "application/json",
        "Content-Type": content_type,
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/servers")
def list_servers(authorization: str | None = Header(default=None)):
    verify_auth(authorization)
    r = httpx.get(f"{PANEL_URL}/api/client/servers", headers=api_headers(), timeout=20)
    if r.status_code >= 400:
        raise HTTPException(status_code=r.status_code, detail=r.text)
    return r.json()


@app.post("/list-files")
def list_files(req: PathRequest, authorization: str | None = Header(default=None)):
    verify_auth(authorization)
    r = httpx.get(
        f"{PANEL_URL}/api/client/servers/{SERVER_ID}/files/list",
        params={"directory": req.path},
        headers=api_headers(),
        timeout=20,
    )
    if r.status_code >= 400:
        raise HTTPException(status_code=r.status_code, detail=r.text)
    return r.json()


@app.post("/read-file")
def read_file(req: PathRequest, authorization: str | None = Header(default=None)):
    verify_auth(authorization)
    r = httpx.get(
        f"{PANEL_URL}/api/client/servers/{SERVER_ID}/files/contents",
        params={"file": req.path},
        headers=api_headers(),
        timeout=20,
    )
    if r.status_code >= 400:
        raise HTTPException(status_code=r.status_code, detail=r.text)
    return {"path": req.path, "content": r.text}


@app.post("/write-file")
def write_file(req: WriteFileRequest, authorization: str | None = Header(default=None)):
    verify_auth(authorization)
    r = httpx.post(
        f"{PANEL_URL}/api/client/servers/{SERVER_ID}/files/write",
        params={"file": req.path},
        content=req.content.encode("utf-8"),
        headers=api_headers("text/plain"),
        timeout=20,
    )
    if r.status_code >= 400:
        raise HTTPException(status_code=r.status_code, detail=r.text)
    return {"status": "saved", "path": req.path}


@app.post("/command")
def send_command(req: CommandRequest, authorization: str | None = Header(default=None)):
    verify_auth(authorization)
    r = httpx.post(
        f"{PANEL_URL}/api/client/servers/{SERVER_ID}/command",
        json={"command": req.command},
        headers=api_headers(),
        timeout=20,
    )
    if r.status_code >= 400:
        raise HTTPException(status_code=r.status_code, detail=r.text)
    return {"status": "sent", "command": req.command}


@app.post("/power")
def send_power(req: PowerRequest, authorization: str | None = Header(default=None)):
    verify_auth(authorization)
    r = httpx.post(
        f"{PANEL_URL}/api/client/servers/{SERVER_ID}/power",
        json={"signal": req.signal},
        headers=api_headers(),
        timeout=20,
    )
    if r.status_code >= 400:
        raise HTTPException(status_code=r.status_code, detail=r.text)
    return {"status": "ok", "signal": req.signal}
