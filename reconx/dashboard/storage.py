"""Private local storage for aggregate reports and access policy."""
import json
import os
from pathlib import Path
import stat
import tempfile
from uuid import UUID

LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")


def check_root(root: Path):
    if not root.is_absolute():
        raise ValueError("Set an absolute report directory")
    meta = root.lstat()
    if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid()
            or meta.st_mode & 0o077):
        raise ValueError("Report directory must be private and owner-only")


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def read_private(path: Path, limit: int):
    check_root(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        meta = os.fstat(fd)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid()
                or meta.st_mode & 0o077 or meta.st_nlink != 1):
            raise ValueError("Expected a private, single-link file")
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError("File exceeds size limit")
    return json.loads(data, object_pairs_hook=unique_fields)


def read_counts(root: Path, job_id: UUID):
    record = read_private(root / f"{job_id}.json", 4096)
    if not isinstance(record, dict) or record.get("job_id") != str(job_id):
        raise ValueError("Report ID mismatch")
    counts = record.get("counts")
    if (not isinstance(counts, dict) or counts.keys() != set(LEVELS)
            or any(type(n) is not int or not 0 <= n <= 10**7 for n in counts.values())):
        raise ValueError("Invalid severity counts")
    return counts


def publish(root: Path, job_id: str, counts):
    """Stage in the same directory so readers never see a partial write."""
    check_root(root)
    temp = tempfile.NamedTemporaryFile(dir=root, prefix=".pending-", delete=False)
    try:
        with temp:
            temp.write(json.dumps({"job_id": job_id, "counts": counts}).encode())
            temp.flush()
            os.fsync(temp.fileno())
        os.replace(temp.name, root / f"{job_id}.json")
    finally:
        Path(temp.name).unlink(missing_ok=True)
