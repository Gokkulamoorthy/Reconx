import io
import json
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from reconx.dashboard.app import app
from reconx.dashboard.import_report import ingest

TOKEN = "a" * 64
AUTH = {"Authorization": "Bearer " + TOKEN}


@pytest.fixture
def sample(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    monkeypatch.delenv("RECONX_ACCESS_FILE", raising=False)
    monkeypatch.setenv("RECONX_RESULTS_DIR", str(tmp_path))
    monkeypatch.setenv("RECONX_REPORT_TOKEN", TOKEN)
    monkeypatch.delenv("RECONX_LOCAL_AI", raising=False)
    job = ingest(io.BytesIO(b'{"target":"private","findings":[{"severity":"high",'
                            b'"description":"hidden"},{"severity":"private"}]}'), tmp_path)
    return "/api/report/" + job, tmp_path / (job + ".json")


def test_live_read(sample):
    url, path = sample
    assert path.stat().st_mode & 0o777 == 0o600
    assert "private" not in path.read_text() and "hidden" not in path.read_text()
    with TestClient(app) as client:
        assert client.get(url).status_code == 401
        assert client.get(url, headers={"Authorization": "Bearer wrong"}).status_code == 401
        result = client.get(url, headers=AUTH)
        assert result.headers["cache-control"] == "no-store"
        assert result.json()["counts"]["HIGH"] == result.json()["counts"]["UNKNOWN"] == 1
        assert result.json()["total"] == 2
        assert client.get("/api/report/" + str(uuid4()), headers=AUTH).status_code == 404
        assert client.get("/api/report/bad", headers=AUTH).status_code == 422
        assert client.post(url + "/draft", headers=AUTH).status_code == 404


def test_no_token(sample, monkeypatch):
    monkeypatch.delenv("RECONX_REPORT_TOKEN")
    with pytest.raises(RuntimeError), TestClient(app):
        pass


@pytest.mark.parametrize("change", ["symlink", "large", "public", "wrong_id", "bad_count"])
def test_reject_files(sample, change):
    _, path = sample
    if change == "symlink":
        path.unlink()
        path.symlink_to("/dev/null")
    elif change == "large":
        path.write_bytes(b"x" * 4097)
    elif change == "public":
        path.chmod(0o644)
    else:
        rec = json.loads(path.read_text())
        if change == "wrong_id":
            rec["job_id"] = str(uuid4())
        else:
            rec["counts"]["HIGH"] = "private"
        path.write_text(json.dumps(rec))
    with TestClient(app) as client:
        assert client.get(sample[0], headers=AUTH).status_code == 503


@pytest.mark.parametrize("data", [b'{}', b'{"status":"queued","findings":[]}', b'{"findings":[1]}'])
def test_invalid_import(tmp_path, data):
    with pytest.raises(ValueError):
        ingest(io.BytesIO(data), tmp_path)


def test_local_draft(sample, monkeypatch):
    url, _ = sample
    monkeypatch.setenv("RECONX_LOCAL_AI", "1")
    replies = [
        httpx.Response(500, text="private"),
        httpx.Response(200, json={"response": "Partial", "done": False}),
        httpx.Response(200, json={"response": "Partial", "done": True, "done_reason": "length"}),
        httpx.Response(200, json={"response": "Partial"}),
        httpx.Response(200, json={"response": "Review.", "done": True}),
    ]

    async def send(self, request, **kwargs):
        req = request
        assert str(req.url) == "http://127.0.0.1:11434/api/generate"
        assert b"private" not in req.content and b"hidden" not in req.content
        assert b"HIGH" in req.content and TOKEN.encode() not in req.content
        response = replies.pop(0)
        response.request = req
        return response

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    with TestClient(app) as client:
        assert client.post(url + "/draft").status_code == 401
        for _ in range(4):
            error = client.post(url + "/draft", headers=AUTH)
            assert error.status_code == 503
            assert "private" not in error.text and "Partial" not in error.text
        result = client.post(url + "/draft", headers=AUTH)
        assert result.json()["unverified_draft"] == "Review."
