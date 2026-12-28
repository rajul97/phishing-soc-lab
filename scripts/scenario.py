"""The simulated Microsoft 365 verification scenario: one case followed from alert to final report."""
from __future__ import annotations

import json
import sys
from email.message import EmailMessage
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.reporting.report import NOTICE, to_markdown, to_pdf  # noqa: E402
from app.workflow.investigation import investigate  # noqa: E402
from scripts.lab_builder import BASE, build_headers, fake_hash  # noqa: E402

WHEN = BASE.replace(day=30, hour=9, minute=12)
BODY = ("We detected an unusual sign-in to your Microsoft 365 account. Verify your account within 24 hours or it will be suspended. "
        "Complete the attached form if the button does not work.")
EMAIL = {
    "record_id": "SCN-M365", "timestamp": WHEN.isoformat(), "split": "scenario", "scenario": "m365_end_to_end",
    "raw_headers": build_headers("security-alert@micros0ft.example", "Action required: verify your Microsoft 365 account", WHEN,
                                 name="Microsoft 365 Security", auth="fnf", ip="203.0.113.66", helo="localhost",
                                 rt="m365.helpdesk@webmail.example", rp="bounce@aged-hijack.example"),
    "body": BODY, "links": [{"href": "https://secure-docs-login.example/m365", "text": "https://login.microsoft.example/verify"}],
    "attachments": [{"filename": "M365_Verification_Form.pdf.html", "mime_type": "text/html", "size": 24188, "sha256": fake_hash("m365-verification-form")}],
    "expected_classification": "phishing", "reasoning": "Simulated credential phishing", "test_labels": "phishing;scenario", "data_origin": "synthetic",
}
INCIDENT = {"record_id": "INC-2026-9001", "timestamp": WHEN.isoformat(), "email_id": "SCN-M365", "alert_source": "User report",
            "reported_by_team": "Finance", "user_action": "clicked link", "asset_criticality": "standard"}


def sample_eml() -> bytes:
    """An .eml for the upload page. The attachment is plain harmless text with an .html name."""
    m = EmailMessage()
    for line in EMAIL["raw_headers"].splitlines():
        k, v = line.split(": ", 1)
        if k != "MIME-Version":
            m[k] = v
    m.set_content(BODY)
    m.add_alternative(f'<p>{BODY}</p><p><a href="{EMAIL["links"][0]["href"]}">{EMAIL["links"][0]["text"]}</a></p>', subtype="html")
    m.add_attachment("Harmless lab placeholder. This is not a form.", subtype="html", filename="M365_Verification_Form.pdf.html")
    for i, part in enumerate(m.walk()):  # fixed boundaries keep the file identical between builds
        if part.is_multipart():
            part.set_boundary(f"lab-boundary-{i}")
    return m.as_bytes()


def run() -> dict:
    case = investigate(INCIDENT, EMAIL)
    a, out = case["analysis"], ROOT / "evidence" / "scenario"
    out.mkdir(parents=True, exist_ok=True)
    pick = lambda *fam: [f for f in a["findings"] if f["family"] in fam and f["strength"] != "info"]  # noqa: E731
    stages = {
        "01_initial_alert": {k: case[k] for k in ("incident_id", "created_at", "alert_source", "reported_by_team", "user_action", "subject", "sender")},
        "02_header_analysis": {"headers": a["header"], "findings": pick("header", "sender")},
        "03_url_analysis": {"urls": a["urls"], "domains": a["domains"]},
        "04_attachment_analysis": a["attachments"],
        "05_ioc_correlation": a["iocs"],
        "06_risk_assessment": {k: a[k] for k in ("score", "family_points", "supporting_families", "confidence", "notes")},
        "07_classification": {"classification": case["classification"], "severity": case["severity"], "decision": case["decision"], "reasoning": case["decision_reason"]},
        "08_timeline": case["timeline"],
    }
    for name, content in stages.items():
        (out / f"{name}.json").write_text(json.dumps({"notice": NOTICE, "content": content}, indent=2, default=str, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    rep = ROOT / "reports" / "incidents"
    rep.mkdir(parents=True, exist_ok=True)
    (rep / "INC-2026-9001.md").write_text(to_markdown(case), encoding="utf-8", newline="\n")
    to_pdf(case, rep / "INC-2026-9001.pdf")
    (ROOT / "datasets/emails/m365_scenario.eml").write_bytes(sample_eml())
    return case


if __name__ == "__main__":
    c = run()
    print(f"{c['incident_id']}  {c['classification']}  {c['score']}/100  {c['severity']}  {c['decision']}")
    for t in c["timeline"]:
        print(f"{t['step']:>2}  {t['timestamp'][11:16]}  {t['stage']:25}{t['outcome'][:110]}")
