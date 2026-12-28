"""Write every dataset from the hand-written cases. Output is deterministic: the same code gives the same files."""
from __future__ import annotations

import csv
import json
import random
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import data_emails, data_headers, data_intel  # noqa: E402
from scripts.lab_builder import BASE, build_headers, fake_hash  # noqa: E402

OUT = ROOT / "datasets"


def ts(i: int, step_h: float = 7) -> str:
    return (BASE + timedelta(hours=i * step_h)).isoformat()


def sha(value: str) -> str:
    return fake_hash(value[5:]) if value.startswith("seed:") else value


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def write_json(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rows, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def tail(cls: str, reasoning: str, labels: str) -> dict:
    return {"expected_classification": cls, "reasoning": reasoning, "test_labels": labels, "data_origin": "synthetic"}


def codes(text: str) -> str:
    return ";".join(sorted(c for c in text.split() if c != "LIST"))


def build_email(case: dict, rid: str, when) -> dict:
    atts = [{"filename": f, "mime_type": m, "size": s, **x, "sha256": sha(x.get("sha256", "")) or fake_hash(f"{rid}:{f}")}
            for f, m, s, x in case["atts"]]
    return {"record_id": rid, "timestamp": when.isoformat(), "split": case["split"], "scenario": case["scenario"],
            "raw_headers": build_headers(case["sender"], case["subject"], when, name=case["name"], **case["hdr"]),
            "body": case["body"], "links": case["links"], "attachments": atts,
            **tail(case["label"], case["why"], f"{case['label']};{case['split']};{case['scenario']}")}


def emails(cases: list[dict], prefix: str, seed: int, step_h: float) -> list[dict]:
    order = list(cases)
    random.Random(seed).shuffle(order)
    return [build_email(c, f"{prefix}-{i:03d}", BASE + timedelta(hours=i * step_h, minutes=(i * 17) % 60))
            for i, c in enumerate(order, 1)]


# Ground truth for the triage decision, written from the playbook and the true label. The workflow never reads this.
def expected_decision(label: str, action: str, asset: str) -> str:
    if label == "phishing":
        return "Escalate to Tier 2" if action != "none" or asset == "critical" else "Contain and close"
    return "Analyst review" if label == "suspicious" else "Close as benign"


def incidents(mail: list[dict], fps: list[dict]) -> list[dict]:
    pick = [m for m in mail if m["expected_classification"] in ("phishing", "suspicious")]
    pick += [m for m in mail if m["expected_classification"] == "spam"][:4] + fps[:6]
    pick.sort(key=lambda m: m["timestamp"])
    acts = ["none", "clicked link", "none", "opened attachment", "none", "submitted credentials", "none", "none", "replied"]
    teams = ["Finance", "People", "Operations", "Sales", "Legal", "Facilities"]
    rows = []
    for i, m in enumerate(pick, 1):
        act = acts[i % len(acts)]
        if act == "opened attachment" and not m["attachments"]:
            act = "none"
        if act in ("clicked link", "submitted credentials") and not m["links"]:
            act = "none"
        if m["expected_classification"] in ("spam", "legitimate"):
            act = "none"
        asset = "critical" if i % 7 == 0 else "standard"
        rows.append({"record_id": f"INC-2026-{i:04d}", "timestamp": m["timestamp"], "email_id": m["record_id"],
                     "alert_source": ["User report", "Gateway alert", "User report", "SIEM rule"][i % 4],
                     "reported_by_team": teams[i % 6], "user_action": act, "asset_criticality": asset,
                     "expected_decision": expected_decision(m["expected_classification"], act, asset),
                     **tail(m["expected_classification"], m["reasoning"], f"incident;{act.replace(' ', '_')};{asset}")})
    return rows


def main() -> dict[str, int]:
    d = data_intel
    dom = [{"record_id": f"DOM-{i:03d}", "timestamp": ts(i), "domain": r[0], "reputation": r[1], "age_days": r[2],
            "source": "IANA / RFC 2606" if r[0] in ("example.com", "example.org") else d.SIM if r[1] != "unknown" or r[2] != "" else "none",
            "verification": "verified" if r[0] in ("example.com", "example.org") else "simulated" if r[1] != "unknown" or r[2] != "" else "unknown",
            "expected_findings": codes(r[4]), **tail(r[3], r[5], f"domain;{r[3]}")} for i, r in enumerate(d.DOMAINS, 1)]
    url = [{"record_id": f"URL-{i:03d}", "timestamp": ts(i), "url": r[0], "link_text": r[1], "redirect_chain": r[2],
            "expected_findings": codes(r[4]), **tail(r[3], r[5], f"url;{r[3]}")} for i, r in enumerate(d.URLS, 1)]
    snd = [{"record_id": f"SND-{i:03d}", "timestamp": ts(i), "display_name": r[0], "address": r[1], "reply_to": r[2],
            "return_path": r[3], "expected_findings": codes(r[5]), **tail(r[4], r[6], f"sender;{r[4]}")}
           for i, r in enumerate(d.SENDERS, 1)]
    att = [{"record_id": f"ATT-{i:03d}", "timestamp": ts(i), "filename": r[0], "mime_type": r[1], "size": r[2],
            "sha256": sha(r[3].get("sha256", "")) or fake_hash(r[0]), "magic": r[3].get("magic", ""),
            "encrypted": int(bool(r[3].get("encrypted"))), "expected_findings": codes(r[5]),
            **tail(r[4], r[6], f"attachment;{r[4]}")} for i, r in enumerate(d.ATTACHMENTS, 1)]
    sys.path.insert(0, str(ROOT))
    from app.modules.threat_intel import ioc_type
    raw = [(sha(r[0]), r[1], r[2], r[3], r[5], d.SIM, "simulated", r[4]) for r in d.IOCS]
    raw += [(v[0], "reference", "high", v[1], "Public reference. Harmless", v[2], "verified", 0) for v in d.VERIFIED]
    ioc = [{"record_id": f"IOC-{i:03d}", "timestamp": (BASE - timedelta(days=r[7])).isoformat(), "indicator": r[0],
            "ioc_type": ioc_type(r[0]), "verdict": r[1], "confidence": r[2], "threat_category": r[3], "source": r[5],
            "verification": r[6], **tail(r[1], r[4], f"ioc;{r[1]};{r[6]}"),
            "data_origin": "public reference" if r[6] == "verified" else "synthetic"} for i, r in enumerate(raw, 1)]
    hdr = [{"record_id": f"HDR-{i:03d}", "timestamp": (BASE + timedelta(hours=7 * i)).isoformat(),
            "raw_headers": build_headers(when=BASE + timedelta(hours=7 * i), **{"subject": "Hello", **spec}),
            "expected_findings": codes(want).split(";") if codes(want) else [], **tail(cls, why, f"header;{cls}")}
           for i, (cls, want, why, spec) in enumerate(data_headers.HEADERS, 1)]
    mail = emails(data_emails.EMAILS, "EML", 11, 7.5)
    fps = emails(data_emails.FP, "FPS", 23, 12)
    inc = incidents(mail, fps)

    write_csv(OUT / "domains/domains.csv", dom)
    write_csv(OUT / "urls/urls.csv", url)
    write_csv(OUT / "senders/senders.csv", snd)
    write_csv(OUT / "attachments/attachments.csv", att)
    write_csv(OUT / "threat_intelligence/iocs.csv", ioc)
    write_json(OUT / "headers/headers.json", hdr)
    write_json(OUT / "emails/emails.json", mail)
    write_json(OUT / "false_positives/false_positives.json", fps)
    write_csv(OUT / "incidents/incidents.csv", inc)

    # Evidence is collected by the real workflow, then labelled with the case's ground truth.
    from app.workflow.investigation import investigate
    by_id = {m["record_id"]: m for m in mail + fps}
    ev = []
    for row in inc:
        for x in investigate(row, by_id[row["email_id"]])["evidence"]:
            if x["type"] != "risk assessment":  # depends on scoring configuration, so it is not frozen as data
                ev.append({"record_id": x["evidence_id"], "timestamp": x["collected_at"], "incident_id": row["record_id"],
                           "email_id": row["email_id"], "stage": x["stage"], "evidence_type": x["type"], "content": x["content"],
                           "sha256": x["sha256"], **tail(row["expected_classification"], x["summary"], f"evidence;{x['type'].replace(' ', '_')}")})
    write_csv(OUT / "evidence/evidence.csv", ev)
    return {"emails": len(mail), "headers": len(hdr), "senders": len(snd), "urls": len(url), "domains": len(dom),
            "attachments": len(att), "threat_intelligence": len(ioc), "incidents": len(inc),
            "false_positives": len(fps), "evidence": len(ev)}


if __name__ == "__main__":
    for name, n in main().items():
        print(f"{name:22}{n}")
