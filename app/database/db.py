"""SQLite storage. The database is derived data: scripts/build_lab.py can rebuild it at any time."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from ..modules.common import ROOT

DB_PATH = ROOT / "data" / "lab.db"
SCHEMA = """
CREATE TABLE emails(email_id TEXT PRIMARY KEY, dataset TEXT, split TEXT, timestamp TEXT, sender TEXT, display_name TEXT,
  subject TEXT, expected TEXT, predicted TEXT, score INTEGER, severity TEXT, confidence INTEGER, analysis TEXT);
CREATE TABLE findings(email_id TEXT REFERENCES emails, family TEXT, code TEXT, strength TEXT, points REAL, detail TEXT, evidence TEXT);
CREATE TABLE iocs(email_id TEXT REFERENCES emails, indicator TEXT, type TEXT, verdict TEXT, verification TEXT, confidence TEXT,
  category TEXT, source TEXT, seen_in TEXT);
CREATE TABLE incidents(incident_id TEXT PRIMARY KEY, email_id TEXT REFERENCES emails, created_at TEXT, subject TEXT, sender TEXT,
  classification TEXT, score INTEGER, severity TEXT, status TEXT, decision TEXT, user_action TEXT, asset_criticality TEXT, record TEXT);
CREATE TABLE timeline(incident_id TEXT REFERENCES incidents, step INTEGER, stage TEXT, timestamp TEXT, action TEXT, outcome TEXT, evidence_ids TEXT);
CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY, incident_id TEXT REFERENCES incidents, stage TEXT, type TEXT, summary TEXT,
  content TEXT, sha256 TEXT, collected_at TEXT);
CREATE TABLE notes(id INTEGER PRIMARY KEY, incident_id TEXT REFERENCES incidents, created_at TEXT, author TEXT, kind TEXT, note TEXT);
CREATE INDEX ix_findings ON findings(email_id); CREATE INDEX ix_iocs ON iocs(email_id); CREATE INDEX ix_ev ON evidence(incident_id);
"""


def connect(path: Path | str = DB_PATH) -> sqlite3.Connection:
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con


def query(sql: str, args: tuple = (), path: Path | str = DB_PATH) -> list[dict]:
    with closing(connect(path)) as con:
        return [dict(r) for r in con.execute(sql, args)]


def _analyst_notes(path: Path) -> list[tuple]:
    if not path.exists():
        return []
    try:
        return [tuple(r.values()) for r in query(
            "SELECT incident_id, created_at, author, kind, note FROM notes WHERE kind='analyst'", path=path)]
    except sqlite3.DatabaseError:
        return []


def rebuild(emails: list[dict], incidents: list[dict], path: Path | str = DB_PATH) -> None:
    """Replace the contents in one transaction. Notes written by a person are carried over."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    kept = _analyst_notes(path)
    with closing(connect(path)) as con, con:
        con.execute("PRAGMA foreign_keys=OFF")
        for t in ("notes", "evidence", "timeline", "incidents", "iocs", "findings", "emails"):
            con.execute(f"DROP TABLE IF EXISTS {t}")
        for statement in filter(str.strip, SCHEMA.split(";")):
            con.execute(statement)
        for m in emails:
            a = m["analysis"]
            con.execute("INSERT INTO emails VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (
                m["record_id"], m["dataset"], m["split"], m["timestamp"], a["header"]["from_address"], a["header"]["from_name"],
                a["header"]["subject"], m["expected_classification"], a["classification"], a["score"], a["severity"],
                a["confidence"], json.dumps(a, default=str, ensure_ascii=False)))
            con.executemany("INSERT INTO findings VALUES(?,?,?,?,?,?,?)", [
                (m["record_id"], f["family"], f["code"], f["strength"], f["points"], f["detail"], f["evidence"]) for f in a["findings"]])
            con.executemany("INSERT INTO iocs VALUES(?,?,?,?,?,?,?,?,?)", [
                (m["record_id"], i["indicator"], i["type"], i["verdict"], i["verification"], i["confidence"],
                 i["threat_category"], i["source"], i["seen_in"]) for i in a["iocs"]])
        for c in incidents:
            con.execute("INSERT INTO incidents VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (
                *(c[k] for k in ("incident_id", "email_id", "created_at", "subject", "sender", "classification", "score",
                                 "severity", "status", "decision", "user_action", "asset_criticality")),
                json.dumps(c, default=str, ensure_ascii=False)))
            con.executemany("INSERT INTO timeline VALUES(?,?,?,?,?,?,?)", [
                (t["incident_id"], t["step"], t["stage"], t["timestamp"], t["action"], t["outcome"], ";".join(t["evidence_ids"])) for t in c["timeline"]])
            con.executemany("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)", [
                tuple(e[k] for k in ("evidence_id", "incident_id", "stage", "type", "summary", "content", "sha256", "collected_at")) for e in c["evidence"]])
            con.executemany("INSERT INTO notes(incident_id, created_at, author, kind, note) VALUES(?,?,?,?,?)", [
                (n["incident_id"], n["created_at"], n["author"], n["kind"], n["note"]) for n in c["notes"]])
        known = {c["incident_id"] for c in incidents}
        con.executemany("INSERT INTO notes(incident_id, created_at, author, kind, note) VALUES(?,?,?,?,?)",
                        [n for n in kept if n[0] in known])


def add_note(incident_id: str, author: str, note: str, path: Path | str = DB_PATH) -> None:
    if not note.strip():
        raise ValueError("The note is empty")
    with closing(connect(path)) as con, con:
        con.execute("INSERT INTO notes(incident_id, created_at, author, kind, note) VALUES(?,?,?,?,?)",
                    (incident_id, datetime.now(timezone.utc).isoformat(timespec="seconds"), author.strip() or "Analyst", "analyst", note.strip()))


def load_incident(incident_id: str, path: Path | str = DB_PATH) -> dict | None:
    rows = query("SELECT record FROM incidents WHERE incident_id=?", (incident_id,), path)
    if not rows:
        return None
    case = json.loads(rows[0]["record"])
    case["notes"] = query("SELECT * FROM notes WHERE incident_id=? ORDER BY id", (incident_id,), path)
    return case
