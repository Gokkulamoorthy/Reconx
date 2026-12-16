"""Import one completed v3 JSON export from stdin, saving only severity totals."""
import json
import os
from pathlib import Path
import sys
from uuid import uuid4

from .app import check_root, LEVELS


def ingest(stream, root):
    check_root(root)
    limit = 16 * 1024 * 1024
    raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Export exceeds 16 MiB")
    record = json.loads(raw)
    if not isinstance(record, dict) or not isinstance(record.get("findings"), list):
        raise ValueError("Expected a findings array")
    if record.get("completed", True) is not True or record.get("status", "completed") != "completed":
        raise ValueError("Incomplete report")
    counts = dict.fromkeys(LEVELS, 0)
    for finding in record["findings"]:
        if not isinstance(finding, dict):
            raise ValueError("Malformed finding")
        level = finding.get("severity")
        level = level.upper() if isinstance(level, str) else "UNKNOWN"
        counts[level if level in counts else "UNKNOWN"] += 1
    job_id = str(uuid4())
    path = root / (job_id + ".json")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as out:
        json.dump({"job_id": job_id, "counts": counts}, out)
    return job_id


if __name__ == "__main__":
    print(ingest(sys.stdin.buffer, Path(os.environ["RECONX_RESULTS_DIR"])))
