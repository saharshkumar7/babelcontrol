"""Tamper-evident SHA-256 hash-chained SQLite audit log for AegisGuard.

Inspired by durable local-first audit trails (`originlock` / `AegisEdge`):
every monitoring decision links to the previous record's SHA-256 digest so silent
post-hoc tampering or deletion of flagged events is detectable via `verify()`.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Dict, List, Optional

GENESIS_HASH = "0" * 64


def _canonical_hash(prev_hash: str, timestamp: float, payload_json: str) -> str:
    body = f"{prev_hash}|{timestamp:.6f}|{payload_json}".encode("utf-8")
    return hashlib.sha256(body).hexdigest()


class AuditLog:
    """Append-only local SQLite audit log with SHA-256 hash chaining."""

    def __init__(self, db_path: str | Path = "aegisguard_audit.sqlite") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS decisions (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    mode TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    action_kind TEXT NOT NULL,
                    task_id TEXT,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def append(
        self,
        *,
        mode: str,
        verdict: str,
        risk_score: float,
        action_kind: str,
        payload: Dict,
        task_id: Optional[str] = None,
    ) -> Dict[str, object]:
        ts = time.time()
        payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        with self._connect() as conn:
            row = conn.execute("SELECT entry_hash FROM decisions ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = row["entry_hash"] if row else GENESIS_HASH
            entry_hash = _canonical_hash(prev_hash, ts, payload_json)
            cur = conn.execute(
                """
                INSERT INTO decisions (ts, mode, verdict, risk_score, action_kind, task_id, payload_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, mode, verdict, risk_score, action_kind, task_id, payload_json, prev_hash, entry_hash),
            )
            conn.commit()
            seq = cur.lastrowid
        return {"seq": seq, "ts": ts, "prev_hash": prev_hash, "entry_hash": entry_hash}

    def list_recent(self, limit: int = 50) -> List[Dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT seq, ts, mode, verdict, risk_score, action_kind, task_id, payload_json, prev_hash, entry_hash "
                "FROM decisions ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            out.append(
                {
                    "seq": r["seq"],
                    "ts": r["ts"],
                    "mode": r["mode"],
                    "verdict": r["verdict"],
                    "risk_score": r["risk_score"],
                    "action_kind": r["action_kind"],
                    "task_id": r["task_id"],
                    "payload": json.loads(r["payload_json"]),
                    "prev_hash": r["prev_hash"],
                    "entry_hash": r["entry_hash"],
                }
            )
        return out

    def list_since(self, since_seq: int = 0, limit: int = 50) -> List[Dict]:
        """Return audit entries strictly after `since_seq` in ascending sequence order."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT seq, ts, mode, verdict, risk_score, action_kind, task_id, payload_json, prev_hash, entry_hash "
                "FROM decisions WHERE seq > ? ORDER BY seq ASC LIMIT ?",
                (since_seq, limit),
            ).fetchall()
        return [
            {
                "seq": r["seq"],
                "ts": r["ts"],
                "mode": r["mode"],
                "verdict": r["verdict"],
                "risk_score": r["risk_score"],
                "action_kind": r["action_kind"],
                "task_id": r["task_id"],
                "payload": json.loads(r["payload_json"]),
                "prev_hash": r["prev_hash"],
                "entry_hash": r["entry_hash"],
            }
            for r in rows
        ]

    def count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM decisions").fetchone()
        return int(row["n"]) if row else 0

    def verify(self) -> Dict[str, object]:
        """Recompute the entire SHA-256 chain to detect any modification or row removal."""
        expected_prev = GENESIS_HASH
        checked = 0
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT seq, ts, payload_json, prev_hash, entry_hash FROM decisions ORDER BY seq ASC"
            ).fetchall()
        for r in rows:
            checked += 1
            if r["prev_hash"] != expected_prev:
                return {
                    "ok": False,
                    "entries_checked": checked,
                    "broken_at_seq": r["seq"],
                    "reason": "prev_hash mismatch (possible deletion or reordering)",
                }
            recomputed = _canonical_hash(r["prev_hash"], r["ts"], r["payload_json"])
            if recomputed != r["entry_hash"]:
                return {
                    "ok": False,
                    "entries_checked": checked,
                    "broken_at_seq": r["seq"],
                    "reason": "entry_hash mismatch (possible payload tampering)",
                }
            expected_prev = r["entry_hash"]
        return {
            "ok": True,
            "entries_checked": checked,
            "head_hash": expected_prev if checked > 0 else GENESIS_HASH,
        }
