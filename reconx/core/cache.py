from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import dataclass
from typing import Any, Optional


DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reconx_cache.db")


@dataclass
class CacheConfig:
    ttl_hours: int = 24


class Cache:
    """Simple SQLite-backed cache with TTL per (target, module)."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH, config: Optional[CacheConfig] = None) -> None:
        self.db_path = db_path
        self.config = config or CacheConfig()
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        # allow usage from different threads/executors
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        cur = self.conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS results (
                target TEXT NOT NULL,
                module TEXT NOT NULL,
                data   TEXT NOT NULL,
                timestamp REAL NOT NULL,
                PRIMARY KEY (target, module)
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS monitor_baseline (
                target TEXT PRIMARY KEY,
                data   TEXT NOT NULL,
                timestamp REAL NOT NULL
            )
            """
        )
        self.conn.commit()

    # --- Generic cache ---

    def get_result(self, target: str, module: str) -> Optional[Any]:
        """Return cached JSON-decoded data if not expired, else None."""
        ttl_seconds = self.config.ttl_hours * 3600
        now = time.time()
        cur = self.conn.cursor()
        cur.execute(
            "SELECT data, timestamp FROM results WHERE target = ? AND module = ?",
            (target, module),
        )
        row = cur.fetchone()
        if not row:
            return None
        if now - row["timestamp"] > ttl_seconds:
            # expired
            cur.execute("DELETE FROM results WHERE target = ? AND module = ?", (target, module))
            self.conn.commit()
            return None
        try:
            return json.loads(row["data"])
        except json.JSONDecodeError:
            return None

    def set_result(self, target: str, module: str, data: Any) -> None:
        cur = self.conn.cursor()
        cur.execute(
            """
            INSERT OR REPLACE INTO results (target, module, data, timestamp)
            VALUES (?, ?, ?, ?)
            """,
            (target, module, json.dumps(data), time.time()),
        )
        self.conn.commit()

    # --- Monitor baseline handling ---

    def save_baseline(self, target: str, data: Any) -> None:
        cur = self.conn.cursor()
        cur.execute(
            """
            INSERT OR REPLACE INTO monitor_baseline (target, data, timestamp)
            VALUES (?, ?, ?)
            """,
            (target, json.dumps(data), time.time()),
        )
        self.conn.commit()

    def load_baseline(self, target: str) -> Optional[Any]:
        cur = self.conn.cursor()
        cur.execute("SELECT data FROM monitor_baseline WHERE target = ?", (target,))
        row = cur.fetchone()
        if not row:
            return None
        try:
            return json.loads(row["data"])
        except json.JSONDecodeError:
            return None

