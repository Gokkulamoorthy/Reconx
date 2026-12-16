from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import io
import json
import os
import time

from fastapi.testclient import TestClient
import pytest

from reconx.dashboard.app import app
from reconx.dashboard.import_report import ingest


@pytest.fixture
def root(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("RECONX_RESULTS_DIR", str(tmp_path))
    monkeypatch.setenv("RECONX_REPORT_TOKEN", "a" * 64)
    monkeypatch.delenv("RECONX_ACCESS_FILE", raising=False)
    monkeypatch.delenv("RECONX_LOCAL_AI", raising=False)
    return tmp_path


def create(root):
    return ingest(io.BytesIO(b'{"findings":[{"severity":" high "}]}'), root)


def auth(key="a"):
    return {"Authorization": "Bearer " + key * 64}


def url(job):
    return "/api/report/" + job


def test_live_import_delete_and_recovery(root):
    job = create(root)
    path = root / (job + ".json")
    original = path.read_bytes()
    path.write_bytes(b"{")
    with TestClient(app, headers=auth()) as client:
        assert client.get(url(job)).status_code == 503
        new = create(root)
        assert client.get(url(new)).json()["counts"]["HIGH"] == 1
        path.write_bytes(original)
        assert client.get(url(job)).status_code == 200
        path.unlink()
        assert client.get(url(job)).status_code == 404


@pytest.mark.parametrize("operation", ["fsync", "replace"])
def test_write_failure(root, monkeypatch, operation):
    def fail(*args):
        raise OSError("simulated write error")
    monkeypatch.setattr(os, operation, fail)
    with pytest.raises(OSError):
        create(root)
    assert not list(root.iterdir())


def test_racing_imports(root):
    with ThreadPoolExecutor(max_workers=8) as pool:
        jobs = list(pool.map(create, [root] * 64))
    assert len(set(jobs)) == len(list(root.iterdir())) == 64
    with TestClient(app, headers=auth()) as client:
        for job in jobs:
            assert client.get(url(job)).json()["job_id"] == job


def test_duplicate_json_fields(root):
    with pytest.raises(ValueError):
        ingest(io.BytesIO(b'{"findings":[],"findings":[]}'), root)


def test_isolation_and_revocation(root, monkeypatch):
    a, b = create(root), create(root)
    policy = root / "access.json"
    def grant(key, job, seconds):
        return (sha256((key * 64).encode()).hexdigest(),
                {"reports": [job], "expires": int(time.time()) + seconds})
    rules = dict([grant("a", a, 300), grant("b", b, 300), grant("c", a, -10)])
    policy.write_text(json.dumps(rules))
    policy.chmod(0o600)
    monkeypatch.setenv("RECONX_ACCESS_FILE", str(policy))
    monkeypatch.setenv("RECONX_LOCAL_AI", "1")
    with pytest.raises(RuntimeError), TestClient(app):
        pass
    monkeypatch.delenv("RECONX_REPORT_TOKEN")
    with TestClient(app) as client:
        for key, own, other in (("a", a, b), ("b", b, a)):
            assert client.get(url(own), headers=auth(key)).status_code == 200
            assert client.get(url(other), headers=auth(key)).status_code == 404
            assert client.post(url(other) + "/draft", headers=auth(key)).status_code == 404
        assert client.get(url(a), headers=auth("c")).status_code == 401
        policy.write_text("{}")
        assert client.get(url(a), headers=auth()).status_code == 401
        policy.write_text("{")
        assert client.get(url(a), headers=auth()).status_code == 503
        policy.unlink()
        assert client.get(url(a), headers=auth()).status_code == 503


def test_permission_change(root):
    job = create(root)
    with TestClient(app, headers=auth()) as client:
        root.chmod(0o755)
        assert client.get(url(job)).status_code == 503
        root.chmod(0o700)
        assert client.get(url(job)).status_code == 200


def test_more_than_ten_thousand_reports(root):
    from uuid import UUID
    # Prepare prior history without running ten thousand durability barriers.
    for number in range(1, 10001):
        job = str(UUID(int=number))
        path = root / (job + ".json")
        path.write_text(json.dumps({"job_id": job, "counts": {
            "CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0, "UNKNOWN": 0
        }}))
        path.chmod(0o600)
    extra = create(root)
    with TestClient(app, headers=auth()) as client:
        for job in [str(UUID(int=1)), str(UUID(int=10000)), extra]:
            assert client.get(url(job)).json()["total"] == 1
