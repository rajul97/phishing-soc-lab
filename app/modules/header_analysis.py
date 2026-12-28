"""Module 1: email header parsing, authentication results and routing consistency."""
from __future__ import annotations

import re
from datetime import timedelta
from email import message_from_string, policy
from email.header import decode_header, make_header
from email.utils import getaddresses, parseaddr, parsedate_to_datetime

from .common import ModuleResult, email_domain, is_ip, lab_config, registered_domain, same_org

IP_RE = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F.:]+)\]")
AUTH_RE = {m: re.compile(rf"\b{m}\s*=\s*([a-z]+)", re.I) for m in ("spf", "dkim", "dmarc")}


def _decode(value: str | None) -> str:
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value))).replace("\n", " ").strip()
    except (LookupError, UnicodeError, ValueError):
        return value.strip()


def _date(value: str | None):
    try:
        d = parsedate_to_datetime(value) if value else None
        return d if d is None or d.tzinfo else d.replace(tzinfo=__import__("datetime").timezone.utc)
    except (TypeError, ValueError):
        return None


def parse_received(value: str) -> dict:
    value = " ".join(value.split())
    m = re.search(r"\bfrom\s+(\S+)", value)
    by = re.search(r"\bby\s+(\S+)", value)
    ip = IP_RE.search(value)
    return {"from": m.group(1).strip("[]();") if m else "", "by": by.group(1).rstrip(";") if by else "",
            "ip": ip.group(1) if ip and is_ip(ip.group(1)) else "",
            "date": _date(value.rsplit(";", 1)[1].strip()) if ";" in value else None}


def parse_headers(raw: str) -> dict:
    """Structured view of the headers. Received hops are ordered newest first, as in the message."""
    msg = message_from_string(raw.strip() + "\n\n", policy=policy.compat32)
    trusted = {d.lower() for d in lab_config()["organisation"]["trusted_authserv_ids"]}
    auth, untrusted, dkim_domain, mailfrom = {}, [], "", ""
    for value in msg.get_all("Authentication-Results") or []:
        value = " ".join(str(value).split())
        server = value.split(";")[0].split()[0].lower() if value.split(";")[0].split() else ""
        if server not in trusted:
            untrusted.append(server)
            continue
        for mech, rx in AUTH_RE.items():
            found = rx.search(value)
            if found and mech not in auth:
                auth[mech] = found.group(1).lower()
        d = re.search(r"header\.d=([\w.-]+)", value)
        dkim_domain = dkim_domain or (d.group(1).lower() if d else "")
        mf = re.search(r"smtp\.mailfrom=([^\s;]+)", value)
        mailfrom = mailfrom or (mf.group(1).lower() if mf else "")
    from_all = [_decode(v) for v in msg.get_all("From") or []]
    # parseaddr() rejects a From with several addresses, which is the spoofing case we need to see. Take the first.
    senders = [x for x in getaddresses(from_all) if x[1]]
    name, addr = senders[0] if senders else ("", "")
    hops = [parse_received(str(v)) for v in msg.get_all("Received") or []]
    external = next((h for h in hops if h["ip"]), None)
    return {
        "from": from_all[0] if from_all else "", "from_name": name, "from_address": addr.lower(),
        "from_domain": email_domain(addr), "from_count": len(senders),
        "to": _decode(msg.get("To")), "subject": _decode(msg.get("Subject")),
        "reply_to": parseaddr(_decode(msg.get("Reply-To")))[1].lower(),
        "return_path": parseaddr(_decode(msg.get("Return-Path")))[1].lower(),
        "message_id": (msg.get("Message-ID") or "").strip(), "date": _date(msg.get("Date")),
        "spf": auth.get("spf", "missing"), "dkim": auth.get("dkim", "missing"), "dmarc": auth.get("dmarc", "missing"),
        "dkim_domain": dkim_domain, "mailfrom": mailfrom, "untrusted_authserv": untrusted,
        "sender_ip": external["ip"] if external else "", "received": hops,
        "list_id": _decode(msg.get("List-Id")), "list_unsubscribe": bool(msg.get("List-Unsubscribe")),
        "precedence": (msg.get("Precedence") or "").lower(),
    }


def analyse_headers(raw: str) -> ModuleResult:
    h = parse_headers(raw)
    r = ModuleResult("header", data=h)
    spf, dkim, dmarc = h["spf"], h["dkim"], h["dmarc"]

    if spf == dkim == dmarc == "missing":
        r.add("AUTH_MISSING", "No Authentication-Results from the trusted gateway, so sender identity is unproven")
    if spf in ("fail", "permerror"):
        r.add("SPF_FAIL", "The sending IP is not authorised by the envelope domain", f"spf={spf} ip={h['sender_ip']}")
    elif spf == "softfail":
        r.add("SPF_SOFTFAIL", "The sending IP is probably not authorised (~all)", f"spf=softfail ip={h['sender_ip']}")
    elif spf in ("none", "neutral"):
        r.add("SPF_NONE", "The envelope domain makes no usable SPF statement", f"spf={spf}")
    if dkim in ("fail", "permerror"):
        r.add("DKIM_FAIL", "The DKIM signature does not verify: content changed or signature forged", f"dkim={dkim}")
    elif dkim == "none":
        r.add("DKIM_NONE", "The message is unsigned", "dkim=none")
    if dmarc == "fail":
        r.add("DMARC_FAIL", "Neither SPF nor DKIM passed in alignment with the visible From domain", "dmarc=fail")
    elif dmarc == "none":
        r.add("DMARC_NONE", "The From domain publishes no DMARC policy", "dmarc=none")
    if h["untrusted_authserv"]:
        r.add("UNTRUSTED_AUTH_RESULTS", "Authentication-Results was added by a server we do not trust and was ignored",
              ", ".join(h["untrusted_authserv"]))

    if not h["from_address"] or not h["from_domain"]:
        r.add("FROM_MALFORMED", "The From header has no usable address", h["from"])
    if h["from_count"] > 1:
        r.add("MULTIPLE_FROM", "More than one From address: clients and filters may show different senders",
              str(h["from_count"]))
    if h["reply_to"] and h["from_domain"] and not same_org(email_domain(h["reply_to"]), h["from_domain"]):
        r.add("REPLY_TO_MISMATCH", "Replies go to a different organisation from the visible sender",
              f"from={h['from_domain']} reply-to={h['reply_to']}")
    if h["return_path"] and h["from_domain"] and not same_org(email_domain(h["return_path"]), h["from_domain"]):
        r.add("RETURN_PATH_MISMATCH", "The envelope sender belongs to a different organisation",
              f"from={h['from_domain']} return-path={h['return_path']}")

    if not h["message_id"]:
        r.add("MESSAGE_ID_MISSING", "Message-ID is absent; normal mail software always adds one")
    else:
        mid = h["message_id"].strip("<>").rsplit("@", 1)[-1].lower()
        known = [h["from_domain"], email_domain(h["return_path"]), h["dkim_domain"]]
        if h["from_domain"] and not any(same_org(mid, k) for k in known if k):
            r.add("MESSAGE_ID_MISMATCH", "Message-ID was created by an unrelated domain", h["message_id"])

    hops = h["received"]
    if not hops:
        r.add("RECEIVED_MISSING", "There are no Received headers, so the route cannot be verified")
    else:
        dates = [x["date"] for x in hops if x["date"]]
        if any(newer < older - timedelta(minutes=5) for newer, older in zip(dates, dates[1:])):
            r.add("RECEIVED_ORDER_ANOMALY", "Relay times run backwards: a hop is forged or a clock is wrong",
                  " <- ".join(d.isoformat() for d in dates))
        if dates and h["date"] and abs(dates[0] - h["date"]) > timedelta(hours=24):
            r.add("DATE_ANOMALY", "The Date header differs from delivery time by more than 24 hours",
                  f"date={h['date'].isoformat()} delivered={dates[0].isoformat()}")
        helo = next((x["from"] for x in hops if x["ip"]), "").lower()
        if helo and (helo in ("localhost", "user", "unknown") or is_ip(helo) or "." not in helo):
            r.add("SUSPICIOUS_HELO", "The delivering server introduced itself with a generic or invalid name", helo)

    if h["list_id"]:
        r.add("LIST_CONTEXT", "List-Id is present: mailing lists often break SPF and DKIM. This header can be forged",
              h["list_id"])
    return r


def org_domain(address: str) -> str:
    return registered_domain(email_domain(address))
