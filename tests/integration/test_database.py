import sqlite3

import pytest

from app.database import db
from app.detection_engine.engine import analyse_email
from app.modules.data import load
from app.modules.email_parser import from_record
from app.workflow.investigation import investigate


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    path = tmp_path_factory.mktemp("db") / "t.db"
    mail = [{**r, "dataset": n, "analysis": analyse_email(from_record(r))} for n in ("emails", "false_positives") for r in load(n)]
    by_id = {m["record_id"]: m for m in mail}
    cases = [investigate(i, by_id[i["email_id"]]) for i in load("incidents")]
    db.rebuild(mail, cases, path)
    return path, mail, cases


def test_counts_and_links(lab):
    path, mail, cases = lab
    n = lambda t: db.query(f"SELECT COUNT(*) n FROM {t}", path=path)[0]["n"]
    assert n("emails") == len(mail) and n("incidents") == len(cases) and n("timeline") == 11 * len(cases)
    assert n("evidence") == sum(len(c["evidence"]) for c in cases)
    assert db.query("PRAGMA foreign_key_check", path=path) == []


def test_round_trip(lab):
    path, _, cases = lab
    got = db.load_incident(cases[0]["incident_id"], path)
    assert got["score"] == cases[0]["score"] and len(got["timeline"]) == 11
    assert db.load_incident("INC-NONE", path) is None


def test_analyst_note_survives_a_rebuild(lab):
    path, mail, cases = lab
    iid = cases[0]["incident_id"]
    db.add_note(iid, "", "Called the sender on a known number'); DROP TABLE notes;--", path)
    db.rebuild(mail, cases, path)
    notes = db.load_incident(iid, path)["notes"]
    assert [n["note"] for n in notes if n["kind"] == "analyst"] == ["Called the sender on a known number'); DROP TABLE notes;--"]
    assert notes[-1]["author"] == "Analyst"


def test_bad_notes_are_rejected(lab):
    with pytest.raises(ValueError):
        db.add_note("INC-2026-0001", "x", "   ", lab[0])
    with pytest.raises(sqlite3.IntegrityError):
        db.add_note("INC-NONE", "x", "note", lab[0])
