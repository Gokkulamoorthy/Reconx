"""Read-only local report service. Bind to loopback."""
from contextlib import asynccontextmanager
from hashlib import sha256
from hmac import compare_digest
import os
from pathlib import Path
import time
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool

from reconx.modules.ai_report import draft
from .storage import check_root, read_counts, read_private


def valid_token(value):
    return 32 <= len(value) <= 256 and value.isascii() and value.isalnum()


def permissions(path, token):
    # Load on demand so revocation takes effect on the next request.
    policy = read_private(path, 65536)
    if not isinstance(policy, dict):
        raise ValueError("Invalid access policy")
    entry = policy.get(sha256(token.encode()).hexdigest())
    if entry is None:
        return None
    if (not isinstance(entry, dict) or type(entry.get("expires")) is not int
            or not isinstance(entry.get("reports"), list)
            or not all(isinstance(v, str) for v in entry["reports"])):
        raise ValueError("Malformed grant")
    if entry["expires"] <= time.time():
        return None
    return frozenset(UUID(v) for v in entry["reports"])


@asynccontextmanager
async def lifespan(app):
    token = os.environ.get("RECONX_REPORT_TOKEN", "")
    policy = os.environ.get("RECONX_ACCESS_FILE")
    if policy is not None:
        if token or not Path(policy).is_absolute():
            raise RuntimeError("Set only an absolute RECONX_ACCESS_FILE in shared mode")
        app.state.policy = Path(policy)
        if not isinstance(read_private(app.state.policy, 65536), dict):
            raise RuntimeError("Invalid access policy")
    else:
        if not valid_token(token):
            raise RuntimeError("Set a random alphanumeric RECONX_REPORT_TOKEN (32-256 chars)")
        app.state.policy = None
    app.state.auth = token.encode()
    app.state.root = Path(os.environ.get("RECONX_RESULTS_DIR", ""))
    check_root(app.state.root)
    app.state.ai = os.environ.get("RECONX_LOCAL_AI") == "1"
    app.state.busy = False
    try:
        yield
    finally:
        app.state.auth = b""


app = FastAPI(lifespan=lifespan, openapi_url=None)


async def authenticate(request, call_next):
    headers = request.headers.getlist("authorization")
    scheme, _, token = headers[0].partition(" ") if len(headers) == 1 else ("", "", "")
    if scheme.lower() == "bearer" and valid_token(token):
        if app.state.policy is not None:
            try:
                allowed = await run_in_threadpool(permissions, app.state.policy, token)
            except (ValueError, OSError, RecursionError):
                return Response(status_code=503)
            if allowed is not None:
                request.state.allowed = allowed
                return await call_next(request)
        elif compare_digest(token.encode(), app.state.auth):
            request.state.allowed = None
            return await call_next(request)
    return Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})


@app.middleware("http")
async def protect(request: Request, call_next):
    response = await authenticate(request, call_next)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.get("/api/report/{job_id}")
async def report(job_id: UUID, request: Request):
    allowed = request.state.allowed
    if allowed is not None and job_id not in allowed:
        raise HTTPException(404, "Report unavailable")
    try:
        counts = await run_in_threadpool(read_counts, app.state.root, job_id)
    except FileNotFoundError:
        raise HTTPException(404, "Report unavailable") from None
    except (ValueError, OSError, RecursionError):
        raise HTTPException(503, "Report temporarily unavailable") from None
    return {"job_id": str(job_id), "counts": counts, "total": sum(counts.values())}


@app.post("/api/report/{job_id}/draft")
async def summary(job_id: UUID, request: Request):
    if not app.state.ai:
        raise HTTPException(404, "Drafts disabled")
    data = await report(job_id, request)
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
