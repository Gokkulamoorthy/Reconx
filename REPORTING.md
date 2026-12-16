# ReconX v3 local report API

Use this single-user service to review severity totals from completed v3 JSON exports. It runs independently of the CLI. It does not start scans or expose raw findings. The local model can draft a paragraph for human review. It cannot verify findings or score risk.

## Try a private workspace

Use Python 3.11+ on macOS or Linux from the repository root. Keep the service on loopback. Use a separate private directory and fresh token per engagement. Anyone with the token can see all indexed summaries in that process.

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

Once startup completes, use the same terminal. The example returns two findings. Stop the process before changing exports.

```sh
printf 'Authorization: Bearer %s\n' "$RECONX_REPORT_TOKEN" | curl -fsS -H @- "http://127.0.0.1:8765/api/report/$JOB"
kill "$SERVER_PID"
```

For real data use `JOB=$(python -m reconx.dashboard.import_report < completed.json)` before starting the service. Use only trusted, reviewed exports. The v3 formatter omits completion status, so the importer accepts missing status and rejects explicit incomplete states. It reads up to 16 MiB of JSON, counts findings without deduplication, maps unexpected severities to UNKNOWN and saves only counts and a generated ID. Keep originals separately for evidence. Restart after imports or deletions. Check that the directory is owner-only (0700) and files are 0600. Clear the token from your shell after stopping.

## Optional local draft

With Ollama running locally, pull `qwen3:4b` and set `export RECONX_LOCAL_AI=1` before starting the server. The endpoint sends only the six counts and fixed instructions to loopback, with no cloud fallback. One draft at a time per process. Render the result as untrusted plain text. Compare every number to the returned counts before sharing.

```sh
printf 'Authorization: Bearer %s\n' "$RECONX_REPORT_TOKEN" | curl -fsS -X POST -H @- "http://127.0.0.1:8765/api/report/$JOB/draft"
```

## Performance and validation

Import time and peak parsing memory scale with input size. Startup reads at most 10,000 compact records and holds one index entry per report. UUID lookups average O(1). Model generation, file reads and HTTP overhead are separate costs. Measure p50 and p95 request latency on the deployment machine before promising a speedup.

```sh
python -m pip install pytest
python -m pytest -q tests/test_secret_redaction.py tests/test_dashboard_reports.py
```

## Review notes for the uploaded v3 snapshot

- The original dashboard accepted caller-selected scope files and plans, exposed result data without user authentication and wrote queued status without dispatch. The separate service here omits those routes. Do not deploy the original dashboard alongside it.
- The original AI prompt included free-form findings and targets. This service sends aggregate counts only. The model has no tools. Redaction is a secondary precaution for supplied strings and does not guarantee arbitrary logs are safe.
- Before shared hosting, add per-user authentication, per-report authorization, retention controls, revocation and cross-account isolation tests. Do not use one shared token for a team.
- Next product milestone: capture reviewer decisions and evidence IDs separately from generated text. Keep unverified items out of confirmed totals and evaluate drafts against reviewed examples.
