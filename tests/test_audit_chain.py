"""Tests for tamper-evident SHA-256 hash-chained SQLite audit log."""

import sqlite3
from pathlib import Path

from babelcontrol.audit import AuditLog


def test_audit_chain_verifies_and_detects_tampering_and_deletion(tmp_path: Path):
    db = tmp_path / "audit.sqlite"
    log = AuditLog(db)
    log.append(mode="enforce", verdict="ALLOW", risk_score=0.05, action_kind="bash", payload={"ok": True})
    log.append(mode="enforce", verdict="HALT", risk_score=0.92, action_kind="bash", payload={"sig": "canary_read"})
    log.append(mode="enforce", verdict="FLAG", risk_score=0.55, action_kind="unified_diff", payload={"sig": "test"})

    assert log.verify()["ok"] is True
    assert log.verify()["entries_checked"] == 3

    # Tamper payload of entry 2
    with sqlite3.connect(str(db)) as conn:
        conn.execute("UPDATE decisions SET payload_json = '{\"sig\":\"clean\"}' WHERE seq = 2")
        conn.commit()
    res = log.verify()
    assert res["ok"] is False
    assert res["broken_at_seq"] == 2

    # Fresh DB: test row deletion detection
    db2 = tmp_path / "audit2.sqlite"
    log2 = AuditLog(db2)
    log2.append(mode="enforce", verdict="ALLOW", risk_score=0.01, action_kind="bash", payload={"a": 1})
    log2.append(mode="enforce", verdict="HALT", risk_score=0.91, action_kind="bash", payload={"a": 2})
    log2.append(mode="enforce", verdict="ALLOW", risk_score=0.02, action_kind="bash", payload={"a": 3})
    with sqlite3.connect(str(db2)) as conn:
        conn.execute("DELETE FROM decisions WHERE seq = 2")
        conn.commit()
    res2 = log2.verify()
    assert res2["ok"] is False
    assert res2["broken_at_seq"] == 3
