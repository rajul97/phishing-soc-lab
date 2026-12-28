"""Verdict lock and tests for bugs that were found while building the project."""
import json
from pathlib import Path

import pytest

from app.detection_engine.engine import analyse_email
from app.modules.data import load
from app.modules.email_parser import from_record
from app.modules.header_analysis import parse_headers
from scripts.lab_builder import build_headers

LOCK = json.loads((Path(__file__).parent / "verdicts.json").read_text(encoding="utf-8"))
MAIL = load("emails") + load("false_positives")


def test_lock_covers_every_email():
    assert set(LOCK) == {m["record_id"] for m in MAIL}


@pytest.mark.parametrize("row", MAIL, ids=lambda r: r["record_id"])
def test_verdict_and_score_unchanged(row):
    """The lock includes the known mistakes. Update it with scripts/run_tests.py --update-lock after a deliberate change."""
    a = analyse_email(from_record(row))
    assert [a["classification"], a["score"]] == LOCK[row["record_id"]]


def test_two_from_addresses_keep_the_first_sender():
    """Python's strict parseaddr() returned nothing here, so the sender was not investigated."""
    h = parse_headers("From: IT <it@harbourline.example>, x@secure-docs-login.example")
    assert h["from_address"] == "it@harbourline.example" and h["from_count"] == 2


def test_one_domain_in_sender_and_link_is_scored_once():
    rec = {"raw_headers": build_headers("a@signfl0w.example"), "body": "", "links": [{"href": "https://signfl0w.example/x", "text": ""}]}
    codes = {f["code"] for f in analyse_email(from_record(rec))["findings"]}
    assert "SENDER_LOOKALIKE" in codes and not codes & {"DOMAIN_LOOKALIKE", "DOMAIN_NEW"}


def test_malicious_intelligence_is_never_filed_as_legitimate():
    """The baseline called a link on a listed, compromised site legitimate because its score was one point low."""
    row = next(m for m in MAIL if m["scenario"] == "quiet_compromised_account")
    assert analyse_email(from_record(row), "scoring_baseline")["classification"] == "legitimate"
    assert analyse_email(from_record(row))["classification"] == "suspicious"
