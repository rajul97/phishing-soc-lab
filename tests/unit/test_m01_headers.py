"""Module 1. Each dataset row holds the findings an analyst expects; the parser must match them exactly."""
import pytest

from app.modules.data import expected, load
from app.modules.header_analysis import analyse_headers, parse_headers

ROWS = load("headers")
RISK = {"benign": {"none", "low"}, "suspicious": {"low", "medium", "high"}, "malicious": {"medium", "high"}}


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r["record_id"])
def test_header_findings(row):
    r = analyse_headers(row["raw_headers"])
    assert r.codes == expected(row), row["reasoning"]
    assert r.risk in RISK[row["expected_classification"]]
    assert all(f.detail for f in r.findings)


def test_folded_received_header_and_ip():
    h = parse_headers("From: a@example.com\nReceived: from x.example\n (x.example [203.0.113.9])\n by mx.harbourline.example; Mon, 02 Nov 2026 08:00:00 +0000")
    assert h["sender_ip"] == "203.0.113.9" and h["received"][0]["by"] == "mx.harbourline.example"


def test_untrusted_pass_is_not_believed():
    h = parse_headers("From: a@example.com\nAuthentication-Results: evil.invalid; spf=pass; dkim=pass; dmarc=pass")
    assert (h["spf"], h["dkim"], h["dmarc"]) == ("missing",) * 3


@pytest.mark.parametrize("raw", ["", "garbage", "From:", "Date: not a date\nFrom: a@example.com", "From: =?bad?q?x?= <a@example.com>", "Received: ;;;\nFrom: <<>>"])
def test_malformed_headers_do_not_crash(raw):
    assert analyse_headers(raw).module == "header"
