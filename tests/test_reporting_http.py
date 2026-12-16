"""Offline HTTP acceptance test. Both services bind only to ephemeral loopback ports."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import secrets
import socket
import subprocess
import sys
from threading import Thread
import time

import httpx


class FixtureSite(BaseHTTPRequestHandler):
    def do_GET(self):
        pages = {
            "/": ("text/html", b'<a href="/completed.json">Example export</a>'),
            "/completed.json": ("application/json", b'{"target":"private.example",'
                                b'"findings":[{"severity":"HIGH","description":"private"},'
                                b'{"severity":"info"},{"severity":null}]}'),
        }
        if self.path not in pages:
            self.send_error(404)
            return
        mime, body = pages[self.path]
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.end_headers()
        self.wfile.write(body)


def test_site_export_to_running_api(tmp_path):
    tmp_path.chmod(0o700)
    token = secrets.token_hex(32)
    env = dict(os.environ, RECONX_RESULTS_DIR=str(tmp_path), RECONX_REPORT_TOKEN=token,
               RECONX_LOCAL_AI="0")
    env.pop("RECONX_ACCESS_FILE", None)
    with ThreadingHTTPServer(("127.0.0.1", 0), FixtureSite) as site, httpx.Client(
        trust_env=False, timeout=5
    ) as client, socket.socket() as sock:
        Thread(target=site.serve_forever, daemon=True).start()
        sock.bind(("127.0.0.1", 0))
        base = f"http://127.0.0.1:{sock.getsockname()[1]}"
        fixture = f"http://127.0.0.1:{site.server_port}"
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "reconx.dashboard.app:app",
             "--fd", str(sock.fileno()), "--no-access-log"],
            env=env, pass_fds=(sock.fileno(),),
        )
        try:
            for _ in range(200):
                assert proc.poll() is None
                try:
                    assert client.get(base).status_code == 401
                    break
                except httpx.ConnectError:
                    time.sleep(0.05)
            else:
                raise AssertionError("HTTP service did not start")
            assert "/completed.json" in client.get(fixture).text
            data = client.get(fixture + "/completed.json").raise_for_status().content
            job = subprocess.check_output(
                [sys.executable, "-m", "reconx.dashboard.import_report"], env=env, input=data
            ).decode().strip()
            url = base + "/api/report/" + job
            header = ("Authorization", "Bearer " + token)
            assert client.get(url, headers=[header, header]).status_code == 401
            result = client.get(url, headers=[header]).raise_for_status()
            counts = result.json()["counts"]
            assert result.json()["total"] == 3
            assert counts["HIGH"] == counts["INFO"] == counts["UNKNOWN"] == 1
            path = tmp_path / (job + ".json")
            assert "private" not in path.read_text() + result.text
            path.unlink()
            assert client.get(url, headers=[header]).status_code == 404
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            site.shutdown()
