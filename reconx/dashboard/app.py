"""Read-only, single-workspace report service. Run with uvicorn on loopback."""
from contextlib import asynccontextmanager
from hmac import compare_digest
import json
import os
from pathlib import Path
import stat
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request

from reconx.modules.ai_report import draft


LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
MAX_BYTES = 4096


def check_root(root):
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise ValueError("Set an absolute, private report directory")
    if root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
        raise ValueError("Report directory must be owner-only")


def load_index(root):
    check_root(root)
    index = {}
    for path in root.glob("*.json"):
        job_id = UUID(path.stem)
        if str(job_id) != path.stem or len(index) >= 10000:
            raise ValueError("Invalid report filename or too many reports")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid()
                    or meta.st_mode & 0o077 or meta.st_nlink != 1):
                raise ValueError("Expected private, single-link report files")
            data = source.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("Report exceeds size limit")
        record = json.loads(data)
        if not isinstance(record, dict) or record.get("job_id") != str(job_id):
            raise ValueError("Report ID mismatch")
        counts = record.get("counts")
        if (not isinstance(counts, dict) or counts.keys() != set(LEVELS)
                or any(type(n) is not int or not 0 <= n <= 10**7 for n in counts.values())):
            raise ValueError("Invalid severity counts")
        index[job_id] = counts
    return index


@asynccontextmanager
async def lifespan(app):
    token = os.environ.get("RECONX_REPORT_TOKEN", "")
    if len(token) < 32 or not token.isascii() or not token.isalnum():
        raise RuntimeError("Set a random alphanumeric RECONX_REPORT_TOKEN (32+ chars)")
    app.state.auth = ("Bearer " + token).encode()
    app.state.index = load_index(Path(os.environ.get("RECONX_RESULTS_DIR", "")))
    app.state.ai = os.environ.get("RECONX_LOCAL_AI") == "1"
    app.state.busy = False
    yield
    app.state.index.clear()
    app.state.auth = b""


app = FastAPI(lifespan=lifespan, openapi_url=None)


@app.middleware("http")
async def protect(request: Request, call_next):
    from fastapi.responses import Response
    headers = request.headers.getlist("authorization")
    if len(headers) != 1 or not compare_digest(headers[0].encode(), app.state.auth):
        response = Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    else:
        response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.get("/api/report/{job_id}")
async def report(job_id: UUID):
    counts = app.state.index.get(job_id)
    if counts is None:
        raise HTTPException(404, "Report unavailable")
    return {"job_id": str(job_id), "counts": counts, "total": sum(counts.values())}


@app.post("/api/report/{job_id}/draft")
async def summary(job_id: UUID):
    if not app.state.ai:
        raise HTTPException(404, "Drafts disabled")
    data = await report(job_id)
    if app.state.busy:
        raise HTTPException(429, "Draft already in progress")
    app.state.busy = True
    try:
        data["unverified_draft"] = await draft(data["counts"])
        return data
    except (TimeoutError, ValueError, OSError):
        raise HTTPException(503, "Local summary unavailable") from None
    finally:
        app.state.busy = False
