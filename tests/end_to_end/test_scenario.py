"""The Microsoft 365 scenario from alert to report, and the same message through the .eml route."""
import json

import pytest

from app.detection_engine.engine import analyse_email
from app.modules.common import ROOT
from app.modules.email_parser import from_eml, from_record
from app.workflow.investigation import investigate
from scripts import scenario

CASE = investigate(scenario.INCIDENT, scenario.EMAIL)
CODES = {f["code"] for f in CASE["analysis"]["findings"]}


def test_all_required_evidence_is_found():
    assert {"SENDER_LOOKALIKE", "BRAND_IMPERSONATION", "REPLY_TO_MISMATCH", "SPF_FAIL", "DMARC_FAIL", "URL_LINK_TEXT_MISMATCH",
            "ATT_DOUBLE_EXTENSION", "ATT_KNOWN_BAD_HASH", "INTEL_HIGH"} <= CODES


def test_outcome():
    assert (CASE["classification"], CASE["severity"], CASE["decision"]) == ("phishing", "Critical", "Escalate to Tier 2")
    assert len(CASE["analysis"]["supporting_families"]) >= 5


@pytest.mark.parametrize("name", ["01_initial_alert", "02_header_analysis", "03_url_analysis", "04_attachment_analysis", "05_ioc_correlation",
                                  "06_risk_assessment", "07_classification", "08_timeline"])
def test_saved_stage_output(name):
    d = json.loads((ROOT / f"evidence/scenario/{name}.json").read_text(encoding="utf-8"))
    assert "SIMULATED" in d["notice"] and d["content"]


def test_saved_report_exists_in_both_formats():
    assert (ROOT / "reports/incidents/INC-2026-9001.md").stat().st_size > 5000
    assert (ROOT / "reports/incidents/INC-2026-9001.pdf").read_bytes()[:5] == b"%PDF-"


def test_eml_route_reaches_the_same_verdict():
    p = from_eml((ROOT / "datasets/emails/m365_scenario.eml").read_bytes())
    assert [a["filename"] for a in p.attachments] == ["M365_Verification_Form.pdf.html"] and p.links[0]["text"].startswith("https://login.microsoft")
    a, b = analyse_email(p), analyse_email(from_record(scenario.EMAIL))
    assert a["classification"] == b["classification"] == "phishing"
    assert {f["code"] for f in b["findings"]} - {f["code"] for f in a["findings"]} == {"ATT_KNOWN_BAD_HASH"}  # the sample file is harmless


@pytest.mark.parametrize("raw", [b"", b"\x00\xff\xfe", b"From: a@example.com\n\nhello", b"Content-Type: multipart/mixed; boundary=x\n\n--x\n", b"From: a@b.example\r\nContent-Type: text/html; charset=bogus\r\n\r\n<a href='http://203.0.113.9/login'>x</a>"])
def test_unusual_input_does_not_crash(raw):
    assert analyse_email(from_eml(raw))["classification"] in ("legitimate", "suspicious", "spam")


def test_html_script_text_is_not_treated_as_message_text():
    p = from_eml(b"From: a@b.example\nContent-Type: text/html\n\n<script>verify your account</script><p>Hello</p>")
    assert p.body == "Hello"
