"""SQLite persistence: scans, findings, reviewer feedback and the LLM audit log.

Privacy by design: full source files are never stored. Each finding keeps
only a redacted snippet (a few lines around the flagged code).
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from app.engine.pipeline import ScanResult
from app.llm.reviewer import AuditEntry

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    label TEXT NOT NULL,
    source TEXT NOT NULL,
    stats TEXT NOT NULL,
    timings TEXT NOT NULL,
    parse_errors TEXT NOT NULL,
    llm_provider TEXT NOT NULL,
    threshold REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    suppressed INTEGER NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (scan_id, id)
);
CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    note TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    prompt_sha256 TEXT NOT NULL,
    prompt TEXT NOT NULL,
    response TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    error TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_feedback_rule ON feedback(rule_id);
"""

VERDICTS = {"true_positive", "false_positive", "accepted_risk", "open"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str):
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.lock = threading.Lock()
        with self.lock:
            self.conn.executescript(SCHEMA)

    # -- scans ------------------------------------------------------------------
    def save_scan(self, result: ScanResult, label: str, source: str, provider: str, threshold: float) -> str:
        scan_id = uuid.uuid4().hex[:12]
        with self.lock, self.conn:
            self.conn.execute(
                "INSERT INTO scans VALUES (?,?,?,?,?,?,?,?,?)",
                (scan_id, _now(), label, source, json.dumps(result.stats), json.dumps(result.timings_ms),
                 json.dumps(result.parse_errors), provider, threshold))
            for f in result.findings:
                data = f.to_dict()
                self.conn.execute(
                    "INSERT OR REPLACE INTO findings (scan_id, id, rule_id, severity, status, suppressed, data) VALUES (?,?,?,?,?,?,?)",
                    (scan_id, data["id"], f.rule_id, f.severity, f.status, int(f.suppressed), json.dumps(data)))
            for entry in result.audit:
                self._add_audit(scan_id, entry)
        return scan_id

    def _add_audit(self, scan_id: str, e: AuditEntry) -> None:
        self.conn.execute(
            "INSERT INTO audit_log (scan_id, finding_id, provider, model, prompt_sha256, prompt, response, latency_ms, error, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (scan_id, e.finding_id, e.provider, e.model, e.prompt_sha256, e.prompt, e.response, e.latency_ms, e.error, _now()))

    def list_scans(self, limit: int = 100) -> list[dict]:
        rows = self.conn.execute("SELECT id, created_at, label, source, stats, timings, llm_provider FROM scans "
                                 "ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,)).fetchall()
        return [{"id": r["id"], "created_at": r["created_at"], "label": r["label"], "source": r["source"],
                 "stats": json.loads(r["stats"]), "timings_ms": json.loads(r["timings"]),
                 "llm_provider": r["llm_provider"]} for r in rows]

    def get_scan(self, scan_id: str) -> Optional[dict]:
        row = self.conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        findings = []
        for f in self.conn.execute("SELECT data, status FROM findings WHERE scan_id = ? ORDER BY rowid", (scan_id,)):
            data = json.loads(f["data"])
            data["status"] = f["status"]
            findings.append(data)
        return {"id": row["id"], "created_at": row["created_at"], "label": row["label"], "source": row["source"],
                "stats": json.loads(row["stats"]), "timings_ms": json.loads(row["timings"]),
                "parse_errors": json.loads(row["parse_errors"]), "llm_provider": row["llm_provider"],
                "threshold": row["threshold"], "findings": findings}

    def delete_scan(self, scan_id: str) -> bool:
        with self.lock, self.conn:
            cur = self.conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            self.conn.execute("DELETE FROM audit_log WHERE scan_id = ?", (scan_id,))
        return cur.rowcount > 0

    # -- feedback (human in the loop) -----------------------------------------------
    def triage(self, scan_id: str, finding_id: str, verdict: str, note: str = "") -> Optional[dict]:
        if verdict not in VERDICTS:
            raise ValueError(f"verdict must be one of {sorted(VERDICTS)}")
        row = self.conn.execute("SELECT rule_id FROM findings WHERE scan_id = ? AND id = ?", (scan_id, finding_id)).fetchone()
        if row is None:
            return None
        with self.lock, self.conn:
            self.conn.execute("UPDATE findings SET status = ? WHERE scan_id = ? AND id = ?", (verdict, scan_id, finding_id))
            self.conn.execute("DELETE FROM feedback WHERE scan_id = ? AND finding_id = ?", (scan_id, finding_id))
            if verdict != "open":
                self.conn.execute("INSERT INTO feedback (scan_id, finding_id, rule_id, verdict, note, created_at) VALUES (?,?,?,?,?,?)",
                                  (scan_id, finding_id, row["rule_id"], verdict, note[:1000], _now()))
        return {"scan_id": scan_id, "finding_id": finding_id, "status": verdict}

    def feedback_stats(self) -> dict[str, tuple[int, int]]:
        stats: dict[str, list[int]] = {}
        for r in self.conn.execute("SELECT rule_id, verdict, COUNT(*) AS n FROM feedback GROUP BY rule_id, verdict"):
            entry = stats.setdefault(r["rule_id"], [0, 0])
            if r["verdict"] in {"true_positive", "accepted_risk"}:
                entry[0] += r["n"]
            elif r["verdict"] == "false_positive":
                entry[1] += r["n"]
        return {k: (v[0], v[1]) for k, v in stats.items()}

    # -- audit log ---------------------------------------------------------------------
    def audit_entries(self, scan_id: str) -> list[dict]:
        rows = self.conn.execute("SELECT finding_id, provider, model, prompt_sha256, prompt, response, latency_ms, error, created_at "
                                 "FROM audit_log WHERE scan_id = ? ORDER BY id", (scan_id,)).fetchall()
        return [dict(r) for r in rows]

    def purge_audit(self, days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        with self.lock, self.conn:
            cur = self.conn.execute("DELETE FROM audit_log WHERE created_at < ?", (cutoff,))
        return cur.rowcount
