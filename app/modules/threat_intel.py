"""Module 5: IOC extraction and correlation against local intelligence.

Every answer carries a verification state:
  verified  - a public fact that can be checked independently (EICAR test hashes, IANA/RFC reservations)
  simulated - synthetic lab intelligence written for this project
  unknown   - no record. Never read as "safe".
"""
from __future__ import annotations

import csv
import re
from functools import lru_cache
from urllib.parse import urlsplit

from .common import DATASETS, ModuleResult, is_ip, registered_domain

HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256"}


def refang(v: str) -> str:
    return re.sub(r"^hxxp", "http", v.strip(), flags=re.I).replace("[.]", ".").replace("(.)", ".").replace("[@]", "@")


def ioc_type(value: str) -> str:
    v = refang(value)
    if re.match(r"^https?://", v, re.I):
        return "url"
    if is_ip(v):
        return "ip"
    if re.fullmatch(r"[0-9a-fA-F]+", v) and len(v) in HASH_LEN:
        return "hash"
    if re.fullmatch(r"[^@\s]+@[\w-]+(\.[\w-]+)+", v):
        return "email"
    if re.fullmatch(r"([\w-]+\.)+[\w-]{2,}", v):
        return "domain"
    return "unknown"


def normalise(value: str) -> str:
    v = refang(value)
    if ioc_type(v) == "url":
        p = urlsplit(v)
        return f"{p.scheme.lower()}://{p.netloc.lower()}{p.path.rstrip('/')}" + (f"?{p.query}" if p.query else "")
    return v.lower().rstrip(".")


@lru_cache(maxsize=None)
def _table() -> dict[str, dict]:
    path = DATASETS / "threat_intelligence" / "iocs.csv"
    if not path.exists():
        return {}
    with path.open(encoding="utf-8", newline="") as f:
        return {normalise(r["indicator"]): r for r in csv.DictReader(f)}


def lookup(value: str) -> dict:
    v = normalise(value)
    row = _table().get(v)
    if not row:
        return {"indicator": v, "type": ioc_type(v), "verdict": "unknown", "verification": "unknown",
                "confidence": "none", "threat_category": "", "source": "no local record"}
    return {"indicator": v, "type": row["ioc_type"],
            **{k: row[k] for k in ("verdict", "verification", "confidence", "threat_category", "source")}}


def extract_iocs(headers: dict, links: list[dict], attachments: list[dict]) -> list[dict]:
    """Collect unique indicators. Our own domains are left out so they never reach a block list."""
    from .common import lab_config
    own = set(lab_config()["organisation"]["domains"])
    found: dict[str, dict] = {}

    def add(value: str, where: str) -> None:
        kind = ioc_type(value) if value else "unknown"
        if kind == "unknown" or kind == "domain" and registered_domain(value) in own \
                or kind == "email" and registered_domain(value.split("@")[1]) in own:
            return
        found.setdefault(normalise(value), {"indicator": normalise(value), "type": kind, "seen_in": where})

    add(headers.get("from_address", ""), "From")
    add(headers.get("from_domain", ""), "From")
    add(headers.get("reply_to", ""), "Reply-To")
    add(headers.get("return_path", ""), "Return-Path")
    add(headers.get("sender_ip", ""), "Received")
    for link in links:
        add(link["href"], "Body link")
        for u in [link["href"], *(link.get("redirect_chain") or [])]:
            try:
                add(urlsplit(u).hostname or "", "Body link")
            except ValueError:
                continue
    for a in attachments:
        add(a.get("sha256") or "", "Attachment")
    return list(found.values())


def correlate(iocs: list[dict], lookup_fn=lookup) -> ModuleResult:
    r = ModuleResult("intel")
    rows = []
    for ioc in iocs:
        hit = lookup_fn(ioc["indicator"])
        rows.append({**hit, **ioc})
        ev = f"{ioc['indicator']} ({ioc['seen_in']}) [{hit['verification']}: {hit['source']}]"
        if hit["verdict"] == "malicious":
            r.add(f"INTEL_{hit['confidence'].upper()}",
                  f"{hit['confidence'].title()}-confidence match: {hit['threat_category']}", ev)
        elif hit["verdict"] == "suspicious":
            r.add("INTEL_LOW", f"Listed as suspicious: {hit['threat_category']}", ev)
        elif hit["verdict"] == "reference":
            r.add("INTEL_REFERENCE", f"Reference record, not a threat: {hit['threat_category']}", ev)
    r.data = {"iocs": rows, "matched": sum(x["verdict"] in ("malicious", "suspicious") for x in rows),
              "unknown": sum(x["verdict"] == "unknown" for x in rows)}
    return r


def hash_lookup(sha256: str) -> dict | None:
    hit = lookup(sha256)
    return hit if hit["verdict"] != "unknown" else None
