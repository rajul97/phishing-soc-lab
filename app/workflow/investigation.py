"""Module 7: the eleven-stage SOC investigation. Produces a timeline, evidence, notes and a reasoned decision."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta

from ..detection_engine.engine import analyse_email
from ..modules.email_parser import from_record

LEVELS = ["Informational", "Low", "Medium", "High", "Critical"]
# (stage, simulated minutes after the alert)
STAGES = [("Alert received", 0), ("Initial triage", 4), ("Email analysis", 9), ("Header investigation", 14),
          ("URL investigation", 21), ("Attachment investigation", 27), ("IOC correlation", 33),
          ("Evidence collection", 39), ("Risk assessment", 44), ("Escalation decision", 50), ("Incident closure", 58)]


def decide(classification: str, user_action: str, asset: str) -> tuple[str, str, str]:
    """Playbook policy: (decision, status, reasoning)."""
    if classification == "phishing":
        if user_action != "none":
            return ("Escalate to Tier 2", "Escalated",
                    f"Phishing is confirmed and the user interacted with it ({user_action}), so the account or device may be compromised")
        if asset == "critical":
            return ("Escalate to Tier 2", "Escalated", "Phishing is confirmed and the recipient uses a critical asset")
        return ("Contain and close", "Closed - true positive",
                "Phishing is confirmed, the user did not interact and the asset is standard, so Tier 1 containment is enough")
    if classification == "suspicious":
        return ("Analyst review", "Pending review",
                "The evidence is mixed. The sender must be verified through a known contact before a verdict")
    kind = "unwanted bulk mail" if classification == "spam" else "legitimate mail"
    return ("Close as benign", "Closed - false positive", f"The evidence is consistent with {kind}")


def adjust_severity(severity: str, classification: str, user_action: str) -> str:
    """Impact raises severity: credentials given away matter more than the same email ignored."""
    if classification == "phishing" and user_action == "submitted credentials":
        return LEVELS[min(LEVELS.index(severity) + 1, 4)]
    return severity


def investigate(incident: dict, email_record: dict, config: str = "scoring") -> dict:
    a = analyse_email(from_record(email_record), config)
    h, inc_id = a["header"], incident["record_id"]
    start = datetime.fromisoformat(incident["timestamp"]) + timedelta(minutes=6)
    when = {name: (start + timedelta(minutes=m)).isoformat() for name, m in STAGES}
    evidence: list[dict] = []

    def keep(stage: str, kind: str, summary: str, content) -> str:
        text = content if isinstance(content, str) else json.dumps(content, sort_keys=True, ensure_ascii=False, default=str)
        eid = f"EVD-{inc_id[4:]}-{len(evidence) + 1:02d}"
        evidence.append({"evidence_id": eid, "incident_id": inc_id, "stage": stage, "type": kind, "summary": summary,
                         "content": text, "sha256": hashlib.sha256(text.encode()).hexdigest(), "collected_at": when[stage]})
        return eid

    def codes(*families: str) -> list[dict]:
        return [f for f in a["findings"] if f["family"] in families and f["strength"] != "info"]

    def outcome(found: list[dict], nothing: str) -> str:
        return "; ".join(f["detail"] for f in found) if found else nothing

    raw_id = keep("Email analysis", "raw headers", "Original header block", email_record["raw_headers"])
    auth_id = keep("Header investigation", "authentication results", f"SPF {h['spf']}, DKIM {h['dkim']}, DMARC {h['dmarc']}",
                   {k: h[k] for k in ("spf", "dkim", "dmarc", "sender_ip", "from_address", "reply_to", "return_path", "message_id")})
    snd_id = keep("Header investigation", "sender record", f"Sender {h['from_address'] or 'missing'}",
                  {"sender": a["sender"], "findings": [f["code"] for f in codes("sender")]})
    url_ids = [keep("URL investigation", "url", f"Link to {u['data'].get('host', 'unparsed target')}", u) for u in a["urls"]]
    att_ids = [keep("Attachment investigation", "attachment metadata", f"File {x['data']['filename']!a}", x) for x in a["attachments"]]
    hits = [i for i in a["iocs"] if i["verdict"] in ("malicious", "suspicious")]
    ioc_ids = [keep("IOC correlation", "ioc match", f"{i['indicator']} matched ({i['verification']})", i) for i in hits]
    risk_id = keep("Risk assessment", "risk assessment", f"Score {a['score']}/100, {a['classification']}",
                   {k: a[k] for k in ("score", "classification", "severity", "confidence", "family_points", "notes")})

    act, asset = incident["user_action"], incident["asset_criticality"]
    sev = adjust_severity(a["severity"], a["classification"], act)
    decision, status, why = decide(a["classification"], act, asset)
    closing = {"Escalated": "Not closed. Handed to Tier 2 with all evidence", "Pending review": "Not closed. Waiting for sender verification"}
    body = codes("content")
    details = {
        "Alert received": (f"{incident['alert_source']} from {incident['reported_by_team']}", f"Case {inc_id} opened for {email_record['record_id']}", []),
        "Initial triage": ("Checked user action and asset", f"User action: {act}. Asset: {asset}", []),
        "Email analysis": ("Read the message as text and saved the headers", outcome(body, "No lure wording found"), [raw_id]),
        "Header investigation": ("Checked authentication, routing and sender identity",
                                 outcome(codes("header", "sender"), "Authentication and sender identity are consistent"), [auth_id, snd_id]),
        "URL investigation": (f"Analysed {len(a['urls'])} link(s) without visiting them",
                              outcome(codes("url", "domain"), "No risky link features" if a["urls"] else "No links present"), url_ids),
        "Attachment investigation": (f"Analysed {len(a['attachments'])} attachment(s) from metadata",
                                     outcome(codes("attachment"), "No risky file features" if a["attachments"] else "No attachments present"), att_ids),
        "IOC correlation": (f"Looked up {len(a['iocs'])} indicator(s) in local intelligence",
                            f"{len(hits)} match(es), {sum(i['verdict'] == 'unknown' for i in a['iocs'])} unknown", ioc_ids),
        "Evidence collection": ("Hashed and numbered the evidence", f"{len(evidence)} items recorded with SHA-256", [e["evidence_id"] for e in evidence]),
        "Risk assessment": ("Scored the combined evidence", f"{a['classification'].title()}, {a['score']}/100, severity {sev}, confidence {a['confidence']}/100", [risk_id]),
        "Escalation decision": (decision, why, [risk_id]),
        "Incident closure": (status, closing.get(status, "Closed. " + why), []),
    }
    timeline = [{"incident_id": inc_id, "step": i, "stage": s, "timestamp": when[s], "action": details[s][0],
                 "outcome": details[s][1], "evidence_ids": details[s][2]} for i, (s, _) in enumerate(STAGES, 1)]
    top = [f["detail"] for f in a["findings"] if f["strength"] in ("strong", "moderate")][:3]
    notes = [{"incident_id": inc_id, "created_at": when["Initial triage"], "author": "Automated workflow", "kind": "auto",
              "note": f"{incident['alert_source']} received. The user reported this action: {act}."},
             {"incident_id": inc_id, "created_at": when["Risk assessment"], "author": "Automated workflow", "kind": "auto",
              "note": "Main evidence: " + ("; ".join(top) if top else "no moderate or strong indicator was found") + "."},
             {"incident_id": inc_id, "created_at": when["Escalation decision"], "author": "Automated workflow", "kind": "auto",
              "note": f"{decision}. {why}."}]
    return {
        "incident_id": inc_id, "email_id": email_record["record_id"], "created_at": when["Alert received"],
        "alert_source": incident["alert_source"], "reported_by_team": incident["reported_by_team"], "user_action": act,
        "asset_criticality": asset, "sender": h["from_address"], "subject": h["subject"], "recipient": h["to"],
        "classification": a["classification"], "score": a["score"], "severity": sev, "confidence": a["confidence"],
        "decision": decision, "status": status, "escalation_reason": why if status == "Escalated" else "",
        "closure_reason": why if status.startswith("Closed") else "", "decision_reason": why,
        "timeline": timeline, "evidence": evidence, "notes": notes, "analysis": a,
    }
