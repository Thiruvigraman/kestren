import os
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
import paramiko

app = FastAPI(title="Kestren SFTP Bridge")

BRIDGE_SECRET = os.environ["BRIDGE_SECRET"]
SFTP_HOST = os.environ["SFTP_HOST"]
SFTP_PORT = int(os.environ.get("SFTP_PORT", "2022"))
SFTP_USER = os.environ["SFTP_USER"]
SFTP_PASS = os.environ["SFTP_PASS"]


class ReadFileRequest(BaseModel):
    path: str


class WriteFileRequest(BaseModel):
    path: str
    content: str


def verify_auth(authorization: str | None):
    if not authorization or authorization != f"Bearer {BRIDGE_SECRET}":
        raise HTTPException(status_code=401, detail="Unauthorized")


def open_sftp():
    transport = paramiko.Transport((SFTP_HOST, SFTP_PORT))
    transport.connect(username=SFTP_USER, password=SFTP_PASS)
    sftp = paramiko.SFTPClient.from_transport(transport)
    return transport, sftp


@app.post("/read-file")
def read_file(req: ReadFileRequest, authorization: str | None = Header(default=None)):
    verify_auth(authorization)
    transport, sftp = open_sftp()
    try:
        with sftp.open(req.path, "r") as f:
            content = f.read().decode("utf-8")
        return {"path": req.path, "content": content}
    finally:
        sftp.close()
        transport.close()


@app.post("/write-file")
def write_file(req: WriteFileRequest, authorization: str | None = Header(default=None)):
    verify_auth(authorization)
    transport, sftp = open_sftp()
    try:
        with sftp.open(req.path, "w") as f:
            f.write(req.content)
        return {"status": "saved", "path": req.path}
    finally:
        sftp.close()
        transport.close()
