# ReconX v3 local report API

Use this single-user service to review severity totals from completed v3 JSON exports. It runs independently of the CLI. It does not start scans or expose raw findings. The local model can draft a paragraph for human review. It cannot verify findings or score risk.

## Try a private workspace

Use Python 3.11+ on macOS or Linux from the repository root. Keep the service on loopback. Unset RECONX_ACCESS_FILE before using the single-user example. Use a separate private directory and fresh token per engagement. Anyone with the token can see all summaries in that process.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dashboard.txt
export RECONX_RESULTS_DIR="$(mktemp -d "$HOME/.reconx-reports.XXXXXXXX")"
export RECONX_REPORT_TOKEN="$(python -c 'import secrets; print(secrets.token_hex(32))')"
JOB=$(printf '%s' '{"findings":[{"severity":"HIGH"},{"severity":"INFO"}]}' | python -m reconx.dashboard.import_report)
echo "$JOB"
python -m uvicorn reconx.dashboard.app:app --host 127.0.0.1 --port 8765 --no-access-log &
SERVER_PID=$!
```

Once startup completes, use the same terminal. The example returns two findings. New imports are visible immediately.

```sh
printf 'Authorization: Bearer %s\n' "$RECONX_REPORT_TOKEN" | curl -fsS -H @- "http://127.0.0.1:8765/api/report/$JOB"
kill "$SERVER_PID"
```

For real data use `JOB=$(python -m reconx.dashboard.import_report < completed.json)` at any time. Use only trusted, reviewed exports. The v3 formatter omits completion status, so the importer accepts missing status and rejects explicit incomplete states. It reads up to 16 MiB of JSON, counts findings without deduplication, maps unexpected severities to UNKNOWN and saves only counts and a generated ID. Keep originals separately for evidence. Imports publish a complete file with an atomic rename. Deletion takes effect on the next lookup. Invalid reports return 503 individually. No directory-wide index or fixed report count limit is used. Monitor free disk space and retain only the reports you need. Check that the directory is owner-only (0700) and files are 0600. Clear the token from your shell after stopping.

## Optional local draft

With Ollama running locally, pull `qwen3:4b` and set `export RECONX_LOCAL_AI=1` before starting the server. The endpoint sends only the six counts and fixed instructions to loopback, with no cloud fallback. One draft at a time per process. Render the result as untrusted plain text. Compare every number to the returned counts before sharing.

```sh
printf 'Authorization: Bearer %s\n' "$RECONX_REPORT_TOKEN" | curl -fsS -X POST -H @- "http://127.0.0.1:8765/api/report/$JOB/draft"
```

## Performance and validation

Import time and peak parsing memory scale with input size. Startup checks directory metadata only. Each UUID lookup opens one file of at most 4096 bytes on a worker thread. Actual latency depends on filesystem load. With scoped access, each request also reads and parses the current policy, bounded at 64 KiB. Measure p50 and p95 request latency on the deployment machine before promising a speedup.

```sh
python -m pip install pytest
python -m pytest -q tests/test_secret_redaction.py tests/test_dashboard_reports.py tests/test_report_storage.py tests/test_reporting_http.py
```

## Review notes for the uploaded v3 snapshot

- The original dashboard accepted caller-selected scope files and plans, exposed result data without user authentication and wrote queued status without dispatch. The separate service here omits those routes. Do not deploy the original dashboard alongside it.
- The original AI prompt included free-form findings and targets. This service sends aggregate counts only. The model has no tools. Redaction is a secondary precaution for supplied strings and does not guarantee arbitrary logs are safe.
- Before shared hosting, add managed identities, audit trails, tenant-level storage isolation, quotas and retention controls. Do not use one shared token for a team.
- Next product milestone: capture reviewer decisions and evidence IDs separately from generated text. Keep unverified items out of confirmed totals and evaluate drafts against reviewed examples.

## Scoped local access

For multiple local readers, stop the server and switch to an explicit access file. The unrestricted single-user token cannot coexist with this mode. Keep the file outside version control in a private directory. Example for one reader and the JOB imported above, with one hour of access:

```sh
unset RECONX_REPORT_TOKEN
export RECONX_ACCESS_FILE="$RECONX_RESULTS_DIR/access.json"
export READER_TOKEN="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export JOB
python - <<'PY'
import hashlib, json, os, time
digest = hashlib.sha256(os.environ["READER_TOKEN"].encode()).hexdigest()
grant = {"reports": [os.environ["JOB"]], "expires": int(time.time()) + 3600}
fd = os.open(os.environ["RECONX_ACCESS_FILE"], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as out:
    json.dump({digest: grant}, out)
PY
python -m uvicorn reconx.dashboard.app:app --host 127.0.0.1 --port 8765 --no-access-log
```

Use READER_TOKEN as the bearer token. Give each reader a distinct random secret. Map each SHA-256 hex digest to a list of report UUIDs and a Unix expiration timestamp. Replace the policy atomically with a private 0600 file to change grants or revoke a token. Unknown or expired tokens return 401. Unassigned and missing reports return 404. A missing or unreadable policy fails closed. Grants apply to both report and optional draft routes. This controls API access only. Anyone who can read the service account's files directly can bypass the API.

## Reproducible functional checks

The HTTP test starts a temporary website and a separate Uvicorn process on loopback. It fetches a synthetic completed export, imports it through the CLI, checks aggregate counts and deletion, then shuts both servers down. It does not exercise scanning or contact a third-party target. The storage tests cover 10,001 records, concurrent imports, failed writes, corrupt reports and per-reader isolation. The optional draft transport is mocked, including incomplete response rejection.
