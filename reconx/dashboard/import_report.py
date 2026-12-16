"""Import one completed v3 JSON export from stdin, saving only severity totals."""
import json
import os
from pathlib import Path
import sys
from uuid import uuid4

from .storage import LEVELS, check_root, publish, unique_fields


def ingest(stream, root):
    check_root(root)
    limit = 16 * 1024 * 1024
    raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Export exceeds 16 MiB")
    record = json.loads(raw, object_pairs_hook=unique_fields)
    if not isinstance(record, dict) or not isinstance(record.get("findings"), list):
        raise ValueError("Expected a findings array")
    if record.get("completed", True) is not True or record.get("status", "completed") != "completed":
        raise ValueError("Incomplete report")
    counts = dict.fromkeys(LEVELS, 0)
    for finding in record["findings"]:
        if not isinstance(finding, dict):
            raise ValueError("Malformed finding")
        level = finding.get("severity")
        level = level.strip().upper() if isinstance(level, str) else "UNKNOWN"
        counts[level if level in counts else "UNKNOWN"] += 1
    job_id = str(uuid4())
    publish(root, job_id, counts)
    return job_id


if __name__ == "__main__":
    try:
        print(ingest(sys.stdin.buffer, Path(os.environ.get("RECONX_RESULTS_DIR", ""))))
    except (ValueError, OSError, RecursionError):
        sys.exit("Import failed. Check JSON, completion status, size and private directory.")
