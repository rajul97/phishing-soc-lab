"""Module 10: incident reports in Markdown and PDF, built from one shared structure so both always agree."""
from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

from ..modules.common import defang

NOTICE = "SIMULATED LAB INCIDENT. All people, organisations, addresses and indicators are synthetic."
FAMILY_NAMES = {"header": "Headers", "sender": "Sender", "url": "Links", "domain": "Domains", "attachment": "Attachments",
                "intel": "Threat intelligence", "content": "Message wording"}


def visible(text) -> str:
    """Show non-Latin and control characters as code points. This exposes homographs and reversed file names."""
    return "".join(c if c in "\n\t" or 32 <= ord(c) < 127 or 160 <= ord(c) < 256 else f"<U+{ord(c):04X}>" for c in str(text))


def _find(case: dict, *families: str) -> list[str]:
    found = [f for f in case["analysis"]["findings"] if f["family"] in families and f["strength"] != "info"]
    return [f"{f['detail']} ({f['strength']}). Evidence: "
            f"{f['evidence'] if f['family'] in ('attachment', 'content') else defang(f['evidence'])}" for f in found]


def containment(case: dict) -> list[str]:
    a, cls, act = case["analysis"], case["classification"], case["user_action"]
    codes = {f["code"] for f in a["findings"]}
    if cls in ("legitimate", "spam"):
        return ["No containment is needed. Release the message, or move it to junk if it is unwanted.", "Tell the reporter the outcome and thank them."]
    if cls == "suspicious":
        return ["Hold the message in quarantine until the check is complete.",
                "Contact the sender on a number you already hold. Do not reply to the message.",
                "Search for other recipients of the same sender and subject."]
    out = ["Remove the message from every mailbox that received it.",
           "Block the sender address and the confirmed malicious indicators listed in this report."]
    if a["urls"]:
        out.append("Check web proxy and DNS logs for visits to the linked domains.")
    if a["attachments"]:
        out.append("Search endpoints for the attachment SHA-256 and quarantine any copy.")
    if act in ("clicked link", "submitted credentials"):
        out.append("Reset the user's password, revoke active sessions and review recent sign-ins and MFA changes.")
    if act == "submitted credentials":
        out.append("Check for new mailbox forwarding rules and unfamiliar application consents.")
    if act == "opened attachment":
        out.append("Isolate the device and start an endpoint investigation.")
    if "CONTENT_PAYMENT_CHANGE" in codes:
        out.append("Tell Finance to stop any related payment and confirm bank details by phone.")
    return out


def lessons(case: dict) -> list[str]:
    codes, h = {f["code"] for f in case["analysis"]["findings"]}, case["analysis"]["header"]
    out = []
    if case["classification"] in ("legitimate", "spam"):
        out.append("Record the reason for closure so that similar reports can be closed faster.")
    if codes & {"SENDER_LOOKALIKE", "DOMAIN_LOOKALIKE", "DOMAIN_HOMOGRAPH"}:
        out.append("Watch for newly registered domains that imitate our brand and key suppliers.")
    if codes & {"DMARC_FAIL", "SPF_FAIL"} and case["classification"] == "phishing":
        out.append("Review the gateway action for messages that fail DMARC.")
    if h["spf"] == h["dmarc"] == "pass" and case["classification"] == "phishing":
        out.append("SPF and DMARC passed. They prove which domain sent the message, not that the sender is honest.")
    if codes & {"VIP_IMPERSONATION", "CONTENT_PAYMENT_CHANGE"}:
        out.append("Require a phone call to a known number for payment and bank detail changes.")
    if case["user_action"] != "none":
        out.append("Follow up with the user in a supportive way and remind staff how to report quickly.")
    return out or ["Keep encouraging staff to report messages they are unsure about."]


def build(case: dict) -> list[tuple[str, list]]:
    """Sections as (title, blocks). A block is a paragraph, ("bullets", [...]) or ("table", header, rows)."""
    a, h = case["analysis"], case["analysis"]["header"]
    snd = a["sender"].get("intel")
    rep = (f"{snd['reputation']} ({snd['verification']} record: {snd['source']}"
           + (f"; domain age {snd['age_days']} days" if snd["age_days"] is not None else "") + ")") if snd else "Unknown. No record exists, and this is not treated as safe"
    fam = ", ".join(FAMILY_NAMES[f].lower() for f in a["supporting_families"]) or "none"
    verdict = {"phishing": "is assessed as phishing", "suspicious": "is suspicious and needs a human decision",
               "spam": "is unwanted bulk mail, not phishing", "legitimate": "is assessed as legitimate"}[case["classification"]]
    bullets = lambda items, none: [("bullets", items)] if items else [none]  # noqa: E731
    url_rows = [[defang(u["data"]["url"]), u["risk"], ", ".join(f["code"] for f in u["findings"] if f["strength"] != "info") or "none"] for u in a["urls"]]
    att_rows = [[x["data"]["filename"], x["data"].get("mime_type", ""), str(x["data"].get("size", "")), x["data"].get("sha256", ""), x["risk"]] for x in a["attachments"]]
    ioc_rows = [[defang(i["indicator"]), i["type"], i["verdict"], i["verification"].upper(), i["confidence"], i["threat_category"] or "-"] for i in a["iocs"]]
    return [
        ("Executive summary", [
            f"A message sent to {defang(case['recipient'])} with the subject \"{case['subject']}\" {verdict}. "
            f"It scored {case['score']} out of 100 with {case['severity']} severity. The main evidence came from: {fam}. "
            f"User action: {case['user_action']}. Decision: {case['decision']}."]),
        ("Incident description", [("table", ["Field", "Value"], [
            ["Incident ID", case["incident_id"]], ["Email record", case["email_id"]], ["Opened (UTC, simulated)", case["created_at"]],
            ["Alert source", f"{case['alert_source']} ({case['reported_by_team']})"], ["User action", case["user_action"]],
            ["Asset criticality", case["asset_criticality"]], ["Status", case["status"]]])]),
        ("Email metadata", [("table", ["Header", "Value"], [
            ["From", f"{h['from_name']} <{defang(h['from_address'])}>"], ["To", defang(h["to"])], ["Subject", h["subject"]],
            ["Date", h["date"] or "missing"], ["Reply-To", defang(h["reply_to"]) or "not set"], ["Return-Path", defang(h["return_path"]) or "not set"],
            ["Message-ID", defang(h["message_id"]) or "missing"], ["Sender IP", defang(h["sender_ip"]) or "not available"]])]),
        ("Sender investigation", [f"Domain reputation: {rep}.", *bullets(_find(case, "sender"), "No risky sender feature was found.")]),
        ("Header analysis", [f"SPF: {h['spf']}. DKIM: {h['dkim']}. DMARC: {h['dmarc']}. Mail hops recorded: {len(h['received'])}.",
                             *bullets(_find(case, "header"), "Authentication and routing are consistent.")]),
        ("URL findings", ([("table", ["Link (defanged)", "Risk", "Findings"], url_rows)] if url_rows else ["The message has no links."])
         + ([("bullets", d)] if (d := _find(case, "domain")) else []) + (["Links were analysed as text and were not visited."] if url_rows else [])),
        ("Attachment findings", [("table", ["File", "Type", "Bytes", "SHA-256", "Risk"], att_rows), *([("bullets", d)] if (d := _find(case, "attachment")) else []),
                                 "Files were assessed from metadata and hashes. Nothing was opened."] if att_rows else ["The message has no attachments."]),
        ("IOC evidence", [("table", ["Indicator (defanged)", "Type", "Verdict", "Intelligence", "Confidence", "Category"], ioc_rows)
                          if ioc_rows else "No external indicators were found.",
                          "SIMULATED means synthetic lab intelligence. VERIFIED means a public fact. UNKNOWN means no record, not safe."]),
        ("Threat classification", [f"Classification: {case['classification']}.", *bullets(_find(case, "content"), "No lure wording was found.")]),
        ("Risk score and severity", [
            f"Score {case['score']}/100. Severity {case['severity']}. Confidence {case['confidence']}/100 (heuristic, not a probability).",
            ("table", ["Evidence source", "Points"], [[FAMILY_NAMES[k], f"{v:g}"] for k, v in a["family_points"].items() if v] or [["None", "0"]]),
            *([("bullets", a["notes"])] if a["notes"] else [])]),
        ("Investigation timeline", [("table", ["#", "Time (UTC)", "Stage", "Action", "Outcome"], [
            [str(t["step"]), t["timestamp"][:16].replace("T", " "), t["stage"], t["action"], t["outcome"]] for t in case["timeline"]])]),
        ("Evidence register", [("table", ["Evidence ID", "Type", "Summary", "SHA-256 (first 16)"], [
            [e["evidence_id"], e["type"], defang(e["summary"]) if e["type"] in ("url", "ioc match", "sender record") else e["summary"], e["sha256"][:16]] for e in case["evidence"]])]),
        ("Analyst decision", [f"{case['decision']}. {case['decision_reason']}.", f"Status: {case['status']}.",
                              ("bullets", [f"{n['author']}: {n['note']}" for n in case["notes"]])]),
        ("Recommended containment actions", [("bullets", containment(case))]),
        ("Lessons learned", [("bullets", lessons(case))]),
    ]


def _md(text) -> str:
    return visible(text).replace("|", "\\|").replace("\n", " ").replace("<", "&lt;").replace(">", "&gt;")


def to_markdown(case: dict) -> str:
    out = [f"# Incident report {case['incident_id']}", "", f"> {NOTICE}", ""]
    for i, (title, blocks) in enumerate(build(case), 1):
        out += [f"## {i}. {title}", ""]
        for b in blocks:
            if isinstance(b, str):
                out += [_md(b), ""]
            elif b[0] == "bullets":
                out += [f"- {_md(x)}" for x in b[1]] + [""]
            else:
                out += ["| " + " | ".join(b[1]) + " |", "|" + " --- |" * len(b[1])]
                out += ["| " + " | ".join(_md(c) for c in row) + " |" for row in b[2]] + [""]
    return "\n".join(out).rstrip() + "\n"


def to_pdf(case: dict, path: Path | str) -> Path:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    ink, grey, rule = colors.HexColor("#191919"), colors.HexColor("#5a5a5a"), colors.HexColor("#d5d8dc")
    base = ParagraphStyle("b", fontName="Helvetica", fontSize=9, leading=12.5, textColor=ink, wordWrap="CJK")
    cell = ParagraphStyle("c", parent=base, fontSize=7.5, leading=9.5)
    head = ParagraphStyle("th", parent=cell, fontName="Helvetica-Bold")
    h1 = ParagraphStyle("h1", parent=base, fontName="Helvetica-Bold", fontSize=17, leading=21)
    h2 = ParagraphStyle("h2", parent=base, fontName="Helvetica-Bold", fontSize=11.5, leading=15, spaceBefore=9, spaceAfter=4)
    widths = {2: [45, 129], 3: [92, 18, 64], 4: [36, 34, 70, 34], 5: [34, 34, 14, 74, 18], 6: [58, 16, 22, 24, 22, 32]}
    p = lambda t, s: Paragraph(escape(visible(t)).replace("\n", "<br/>"), s)  # noqa: E731

    def table(b):
        w = [8, 27, 34, 43, 62] if b[1][0] == "#" else widths[len(b[1])]
        t = Table([[p(c, head) for c in b[1]], *[[p(c, cell) for c in row] for row in b[2]]], colWidths=[x * mm for x in w], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef1f4")), ("LINEBELOW", (0, 0), (-1, -1), 0.4, rule),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                               ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4)]))
        return t

    story = [p(f"Incident report {case['incident_id']}", h1), Spacer(1, 3),
             p(f"{case['classification'].title()}  |  {case['severity']} severity  |  {case['score']}/100  |  {case['status']}", base),
             p(NOTICE, ParagraphStyle("n", parent=base, textColor=grey, fontSize=8)), Spacer(1, 4)]
    for i, (title, blocks) in enumerate(build(case), 1):
        flow = []
        for b in blocks:
            if isinstance(b, str):
                flow.append(p(b, base))
            elif b[0] == "bullets":
                flow += [Paragraph(escape(visible(x)), ParagraphStyle("li", parent=base, leftIndent=11, bulletIndent=2), bulletText="\u2022") for x in b[1]]
            else:
                flow.append(table(b))
            flow.append(Spacer(1, 3))
        story += [KeepTogether([p(f"{i}. {title}", h2), flow[0]]), *flow[1:]]

    def footer(canvas, doc):
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(grey)
        canvas.drawString(18 * mm, 10 * mm, f"{case['incident_id']}  |  Simulated lab incident")
        canvas.drawRightString(192 * mm, 10 * mm, f"Page {doc.page}")

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    SimpleDocTemplate(str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=17 * mm,
                      title=f"Incident report {case['incident_id']}", author="Phishing SOC Lab", invariant=1).build(story, onFirstPage=footer, onLaterPages=footer)
    return path
