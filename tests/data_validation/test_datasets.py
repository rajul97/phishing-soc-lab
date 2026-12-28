"""Rules every dataset must meet: size, required fields, unique content and safe synthetic values."""
import hashlib
import ipaddress
import json
import re

import pytest

from app.modules.common import ROOT
from app.modules.data import FILES, load

ALL = {n: load(n) for n in FILES}
KEY = {"emails": "raw_headers", "headers": "raw_headers", "false_positives": "raw_headers", "senders": "address", "urls": "url", "domains": "domain",
       "attachments": "filename", "threat_intelligence": "indicator", "incidents": "email_id", "evidence": "content"}
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


@pytest.mark.parametrize("name", FILES)
def test_size_and_required_fields(name):
    rows = ALL[name]
    assert len(rows) >= 50
    ids = [r["record_id"] for r in rows]
    assert len(ids) == len(set(ids))
    for r in rows:
        for f in ("record_id", "timestamp", "expected_classification", "reasoning", "test_labels", "data_origin"):
            assert r[f], f"{r['record_id']} has no {f}"
        assert re.match(r"2026-\d\d-\d\dT", r["timestamp"])


@pytest.mark.parametrize("name", [n for n in FILES if n != "evidence"])
def test_records_are_not_copies(name):
    values = [r[KEY[name]] for r in ALL[name]]
    if name == "senders":
        values = [(r["display_name"], r["address"]) for r in ALL[name]]
    assert len(set(values)) == len(values)
    if name in ("emails", "false_positives"):
        assert len({r["body"] for r in ALL[name]}) == len(values) and len({r["scenario"] for r in ALL[name]}) == len(values)


@pytest.mark.parametrize("name", FILES)
def test_only_reserved_names_and_addresses(name):
    text = json.dumps(ALL[name], ensure_ascii=False).lower()
    for host in re.findall(r"(?:https?://|@)(?:[^\s/\"'<>\\@]+@)?((?:[\w-]+\.)+[a-z]{2,})", text):
        assert re.search(r"(\.example|\.invalid|\.test|\.internal|\.localdomain|^example\.(com|net|org))$", host), host
    for ip in re.findall(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])", text):
        assert any(ipaddress.ip_address(ip) in n for n in DOC_NETS), ip


def test_label_mix():
    n = {k: sum(r["expected_classification"] == k for r in ALL["emails"]) for k in ("phishing", "suspicious", "spam", "legitimate")}
    assert min(n.values()) >= 10
    assert {r["expected_classification"] for r in ALL["false_positives"]} == {"legitimate"}


def test_references_and_evidence_integrity():
    mail = {r["record_id"] for r in ALL["emails"] + ALL["false_positives"]}
    inc = {r["record_id"] for r in ALL["incidents"]}
    assert {r["email_id"] for r in ALL["incidents"]} <= mail
    for r in ALL["evidence"]:
        assert r["incident_id"] in inc and hashlib.sha256(r["content"].encode()).hexdigest() == r["sha256"]


def test_intelligence_is_labelled_honestly():
    for r in ALL["threat_intelligence"]:
        assert (r["verification"] == "verified") == (r["data_origin"] == "public reference") and r["source"]


def test_no_secrets_in_the_repository():
    bad = re.compile(r"(AKIA[0-9A-Z]{16}|ghp_\w{30,}|-----BEGIN [A-Z ]*PRIVATE KEY|VT_API_KEY\s*=\s*['\"]?[0-9a-f]{64})")
    for p in ROOT.rglob("*"):
        rel = p.relative_to(ROOT).parts
        if p.is_file() and p.suffix in (".py", ".md", ".yaml", ".toml", ".json", ".csv", ".example", ".txt", ".eml", ".ini", ".ps1") and rel[0] not in (".git", ".venv", "venv", "data"):
            assert not bad.search(p.read_text(encoding="utf-8")), p
