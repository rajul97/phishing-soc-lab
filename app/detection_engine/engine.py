"""Module 6: combine evidence into one explainable verdict. See docs/DETECTION_METHODOLOGY.md."""
from __future__ import annotations

from ..modules import threat_intel
from ..modules.attachment_analysis import analyse_attachment
from ..modules.common import INFO, MODERATE, STRONG, WEAK, Finding, ModuleResult, registered_domain, scoring_config
from ..modules.content_analysis import analyse_content
from ..modules.email_parser import ParsedEmail
from ..modules.header_analysis import analyse_headers
from ..modules.sender_reputation import analyse_sender
from ..modules.url_analysis import analyse_domain, analyse_url

FAMILIES = ["header", "sender", "url", "domain", "attachment", "intel", "content"]
LIST_FRAGILE = {"SPF_FAIL", "SPF_SOFTFAIL", "DKIM_FAIL", "DMARC_FAIL", "RETURN_PATH_MISMATCH", "REPLY_TO_MISMATCH"}

BULK_REPUTATION = {"SENDER_SUSPICIOUS_REPUTATION", "DOMAIN_SUSPICIOUS_REPUTATION"}
SENDER_EQUIVALENT = {"DOMAIN_LOOKALIKE", "DOMAIN_HOMOGRAPH", "DOMAIN_NEW", "DOMAIN_YOUNG", "DOMAIN_BAD_REPUTATION",
                     "DOMAIN_SUSPICIOUS_REPUTATION", "REPUTATION_UNKNOWN", "REPUTATION_KNOWN_GOOD"}


def collect(email: ParsedEmail) -> dict[str, list[ModuleResult]]:
    head = analyse_headers(email.raw_headers)
    h = head.data
    urls = [analyse_url(l["href"], l.get("text", ""), l.get("redirect_chain")) for l in email.links]
    hosts = dict.fromkeys(u.data["registered_domain"] for u in urls if u.data.get("registered_domain"))
    iocs = threat_intel.extract_iocs(h, email.links, email.attachments)
    return {
        "header": [head],
        "sender": [analyse_sender(h["from_name"], h["from_address"], h["reply_to"], h["return_path"])],
        "url": urls,
        "domain": [analyse_domain(d) for d in hosts],
        "attachment": [analyse_attachment(a, threat_intel.hash_lookup) for a in email.attachments],
        "intel": [threat_intel.correlate(iocs)],
        "content": [analyse_content(h["subject"], email.body)],
    }


def deduplicate(results: dict[str, list[ModuleResult]]) -> list[Finding]:
    """Count each fact once. The same code from two links or two modules is one piece of evidence."""
    seen, out = set(), []
    sender_domain = registered_domain(results["header"][0].data["from_domain"])
    for family in FAMILIES:
        for res in results[family]:
            # A link back to the sender's own domain repeats what the sender module already reported.
            same = family == "domain" and res.data.get("registered_domain") == sender_domain
            for f in res.findings:
                if same and f.code in SENDER_EQUIVALENT:
                    continue
                key = f.code if f.strength != INFO else (f.code, f.evidence)
                if key not in seen:
                    seen.add(key)
                    out.append(f)
    # A known-bad hash or domain also appears as an intel match. Keep one, so one record cannot corroborate itself.
    codes = {f.code for f in out}
    if codes & {"ATT_KNOWN_BAD_HASH", "DOMAIN_BAD_REPUTATION", "SENDER_BAD_REPUTATION"}:
        dup = [f for f in out if f.code in ("DOMAIN_BAD_REPUTATION", "SENDER_BAD_REPUTATION", "ATT_KNOWN_BAD_HASH")]
        intel_values = " ".join(f.evidence for f in out if f.family == "intel" and f.strength != INFO)
        out = [f for f in out if f not in dup or f.evidence.split("...")[0].split(" [")[0] not in intel_values]
    return out


def score(findings: list[Finding], header: dict, spam_terms: list[str], cfg: dict) -> dict:
    points, fam_strength = {f: 0.0 for f in FAMILIES}, {f: set() for f in FAMILIES}
    is_list = bool(header.get("list_id"))
    for f in findings:
        if f.strength == INFO:
            continue
        p = cfg["points"][f.code]
        if is_list and f.code in LIST_FRAGILE:
            p *= 1 - cfg["list_context_discount"]
        points[f.family] += p
        fam_strength[f.family].add(f.strength)
    capped = {k: min(v, cfg["family_caps"][k]) for k, v in points.items()}
    raw = sum(capped.values())
    notes = []

    supporting = [k for k, s in fam_strength.items() if s & {MODERATE, STRONG}]
    evidence_families = [k for k, s in fam_strength.items() if s]
    risky = [f for f in findings if f.strength != INFO]
    rule = cfg["corroboration"]
    total = raw
    codes = {f.code for f in findings}
    for combo in cfg["combinations"]:
        if all(codes & set(group) for group in combo["any_of"]):
            total += combo["points"]
            notes.append(f"Correlation +{combo['points']}: {combo['name']}")

    known_good = any(f.code == "REPUTATION_KNOWN_GOOD" and f.family == "sender" for f in findings)
    if known_good and header.get("dmarc") == "pass" and not any(f.strength == STRONG for f in risky):
        total = max(0, total - cfg["mitigation"]["known_good_authenticated"])
        notes.append("Reduced: known sender that passed DMARC, with no strong finding")
    if len(risky) == 1 and risky[0].strength == WEAK and total > rule["single_weak_cap"]:
        total = rule["single_weak_cap"]
        notes.append("Capped: only one weak indicator")
    if len(evidence_families) == 1 and total > rule["single_family_cap"]:
        total = rule["single_family_cap"]
        notes.append("Capped: all evidence comes from one source")
    th = cfg["thresholds"]
    strong = [f.family for f in risky if f.strength == STRONG]
    strong_pair = rule["strong_pair_counts"] and len(evidence_families) > 1 and any(strong.count(x) >= 2 for x in strong)
    if total >= th["phishing"] and len(supporting) < rule["min_families_for_phishing"] and not strong_pair:
        total = th["phishing"] - 1
        notes.append("Held at suspicious: no second independent source with moderate or strong evidence")
    if cfg["review_floor"] and total < th["suspicious"] and any(f.strength == STRONG or f.code == "INTEL_MEDIUM" for f in risky):
        total = th["suspicious"]
        notes.append("Raised to suspicious: strong or malicious-intelligence evidence must be seen by an analyst")
    total = int(round(min(100, total)))

    if total >= th["phishing"]:
        label = "phishing"
    elif total >= th["suspicious"]:
        label = "suspicious"
    elif len(spam_terms) >= 2 or spam_terms and (header.get("list_unsubscribe") or header.get("precedence") == "bulk") \
            and not known_good:
        label = "spam"
    else:
        label = "legitimate"
    if cfg["spam_override"] and label == "suspicious" and len(spam_terms) >= 2 \
            and not {f.code for f in risky if f.strength != WEAK} - BULK_REPUTATION:
        label = "spam"
        notes.append("Bulk-mail reputation and wording, with no phishing indicator")
    if label == "spam" and known_good and header.get("dmarc") == "pass":
        label = "legitimate"
        notes.append("Bulk wording from a known, authenticated sender is treated as wanted mail")
    return {"classification": label, "score": total, "raw_score": round(raw, 1), "family_points": capped,
            "supporting_families": supporting, "notes": notes}


def severity_for(total: int, cfg: dict) -> str:
    return next((name for name, floor in cfg["severity"].items() if total >= floor), "Informational")


def confidence_for(verdict: dict, header: dict, results: dict, cfg: dict) -> int:
    """Heuristic 0-100: distance from the nearest threshold, corroboration and evidence coverage. Not a probability."""
    s, th = verdict["score"], cfg["thresholds"]
    margin = min(abs(s - th["phishing"]), abs(s - th["suspicious"])) / 30
    coverage = [header["dmarc"] != "missing", bool(header["sender_ip"]),
                bool(results["sender"][0].data.get("intel"))]
    corroboration = min(len(verdict["supporting_families"]), 4) / 4 if s >= th["suspicious"] else 0.5
    return int(round(35 + 30 * min(margin, 1) + 20 * corroboration + 15 * sum(coverage) / 3))


def analyse_email(email: ParsedEmail, config: str = "scoring") -> dict:
    cfg = scoring_config(config)
    results = collect(email)
    findings = deduplicate(results)
    header = results["header"][0].data
    verdict = score(findings, header, results["content"][0].data["spam_terms"], cfg)
    risky = sorted((f for f in findings if f.strength != INFO), key=lambda f: -cfg["points"][f.code])
    return {
        **verdict, "severity": severity_for(verdict["score"], cfg),
        "confidence": confidence_for(verdict, header, results, cfg), "config_version": cfg["version"],
        "reasons": [f.detail for f in risky],
        "findings": [{**f.to_dict(), "points": cfg["points"].get(f.code, 0)} for f in
                     risky + [f for f in findings if f.strength == INFO]],
        "header": header, "sender": results["sender"][0].data,
        "urls": [r.to_dict() for r in results["url"]], "domains": [r.to_dict() for r in results["domain"]],
        "attachments": [r.to_dict() for r in results["attachment"]], "iocs": results["intel"][0].data["iocs"],
        "spam_terms": results["content"][0].data["spam_terms"], "body": email.body,
    }
