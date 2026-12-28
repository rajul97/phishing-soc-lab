import re

import pytest
from pypdf import PdfReader

from app.modules.data import load
from app.reporting.report import build, to_markdown, to_pdf, visible
from app.workflow.investigation import investigate

MAIL = {m["record_id"]: m for m in load("emails") + load("false_positives")}
CASES = [investigate(i, MAIL[i["email_id"]]) for i in load("incidents")]
SECTIONS = ["Executive summary", "Incident description", "Email metadata", "Sender investigation", "Header analysis", "URL findings", "Attachment findings",
            "IOC evidence", "Threat classification", "Risk score and severity", "Investigation timeline", "Evidence register", "Analyst decision",
            "Recommended containment actions", "Lessons learned"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["incident_id"])
def test_report_has_every_section_in_both_formats(case, tmp_path):
    md = to_markdown(case)
    assert re.findall(r"^## \d+\. (.+)$", md, re.M) == SECTIONS == [t for t, _ in build(case)]
    assert case["incident_id"] in md and f"{case['score']}/100" in md and "SIMULATED" in md
    assert not re.search(r"https?://", md), "links must be defanged"
    reader = PdfReader(to_pdf(case, tmp_path / "r.pdf"))
    text = " ".join(" ".join(p.extract_text() for p in reader.pages).split())
    assert all(s in text for s in SECTIONS) and case["incident_id"] in text and case["decision"] in text


def test_pdf_is_reproducible(tmp_path):
    assert to_pdf(CASES[0], tmp_path / "a.pdf").read_bytes() == to_pdf(CASES[0], tmp_path / "b.pdf").read_bytes()


def test_hidden_characters_are_shown():
    assert visible("cv_\u202excod.scr") == "cv_<U+202E>xcod.scr" and visible("Micr\u043esoft") == "Micr<U+043E>soft" and visible("Café") == "Café"
