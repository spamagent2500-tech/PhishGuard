from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


def _connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=8)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with _connect(path) as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL CHECK(kind IN ('url', 'email')),
            input_text TEXT NOT NULL,
            score INTEGER NOT NULL,
            risk TEXT NOT NULL,
            summary TEXT NOT NULL,
            result_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC)")


def save_scan(path: str, kind: str, input_text: str, result: dict) -> int:
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    summary = "; ".join(item["title"] for item in result.get("reasons", [])[:3]) or "No strong indicators"
    with _connect(path) as conn:
        cursor = conn.execute(
            "INSERT INTO scans(kind,input_text,score,risk,summary,result_json,created_at) VALUES(?,?,?,?,?,?,?)",
            (kind, input_text, result["score"], result["risk"], summary, json.dumps(result, ensure_ascii=False), created),
        )
        return int(cursor.lastrowid or 0)


def list_scans(path: str, limit: int = 100) -> list[dict]:
    with _connect(path) as conn:
        rows = conn.execute("SELECT id,kind,input_text,score,risk,summary,created_at FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]


def get_scan(path: str, scan_id: int) -> dict | None:
    with _connect(path) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        return None
    item = dict(row)
    item["result"] = json.loads(item.pop("result_json"))
    return item


def delete_scan(path: str, scan_id: int) -> bool:
    with _connect(path) as conn:
        cursor = conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
        return cursor.rowcount > 0


def stats(path: str) -> dict:
    with _connect(path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        high = conn.execute("SELECT COUNT(*) FROM scans WHERE risk='HIGH RISK'").fetchone()[0]
        medium = conn.execute("SELECT COUNT(*) FROM scans WHERE risk='MEDIUM RISK'").fetchone()[0]
        low = conn.execute("SELECT COUNT(*) FROM scans WHERE risk='LOW RISK'").fetchone()[0]
        recent = conn.execute("SELECT id,kind,input_text,score,risk,summary,created_at FROM scans ORDER BY id DESC LIMIT 5").fetchall()
    return {"total": total, "high": high, "medium": medium, "low": low, "recent": [dict(row) for row in recent]}
