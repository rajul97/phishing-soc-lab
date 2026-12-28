"""Module 2: who the message claims to be from, compared with what is known about that sender."""
from __future__ import annotations

import re

from . import domain_intel
from .common import (ModuleResult, ascii_skeleton, email_domain, lab_config, lookalike_of, registered_domain, same_org)

ROLE_WORDS = r"(?:secure|security|verify|verification|account|update|support|alert|billing|login|admin)"
LOCAL_PATTERN = re.compile(rf"\d{{5,}}|(?:{ROLE_WORDS}[-_.]?){{2,}}|^[bcdfghjklmnpqrstvwxz]{{7,}}$", re.I)


def claimed_brand(text: str) -> tuple[str, list[str]] | None:
    text = " ".join(ascii_skeleton(text).split())
    for brand, spec in lab_config()["brands"].items():
        if any(re.search(rf"\b{re.escape(k)}\b", text) for k in spec["keywords"]):
            return brand, spec["domains"]
    return None


def analyse_sender(display_name: str, address: str, reply_to: str = "", return_path: str = "",
                   lookup=domain_intel.lookup) -> ModuleResult:
    cfg, address = lab_config(), (address or "").strip().lower()
    dom = email_domain(address)
    r = ModuleResult("sender", data={"display_name": display_name, "address": address, "domain": dom,
                                     "reply_to": reply_to, "return_path": return_path})
    if not dom:
        r.add("INVALID_INPUT", "There is no valid sender address to investigate", address)
        return r
    org = cfg["organisation"]

    brand = claimed_brand(display_name)
    if brand and not any(same_org(dom, d) for d in brand[1]):
        r.add("BRAND_IMPERSONATION", f"The display name claims to be {brand[0]} but the domain is not theirs",
              f"{display_name} <{address}>")
    shown = re.search(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", display_name or "")
    if shown and not same_org(email_domain(shown.group()), dom):
        r.add("DISPLAY_ADDRESS_MISMATCH", "The display name shows a different email address from the real one",
              f"shown={shown.group()} real={address}")
    internal = any(same_org(dom, d) for d in org["domains"])
    name = " ".join(ascii_skeleton(display_name or "").split())
    if not internal and any(v.lower() in name for v in org["vip_names"]):
        r.add("VIP_IMPERSONATION", "The name matches a senior employee but the address is external",
              f"{display_name} <{address}>")
    hit = lookalike_of(dom)
    if hit:
        r.add("SENDER_LOOKALIKE", f"The sender domain imitates {hit[0]} ({hit[1]})", dom)
    if reply_to and not same_org(email_domain(reply_to), dom):
        r.add("REPLY_TO_MISMATCH", "Replies go to a different organisation from the visible sender",
              f"from={dom} reply-to={reply_to}")
    if return_path and not same_org(email_domain(return_path), dom):
        r.add("RETURN_PATH_MISMATCH", "The envelope sender belongs to a different organisation",
              f"from={dom} return-path={return_path}")
    if LOCAL_PATTERN.search(address.split("@")[0]):
        r.add("SENDER_LOCAL_PATTERN", "The mailbox name looks machine-generated or stacks security words",
              address.split("@")[0])
    if registered_domain(dom) in cfg["freemail_domains"]:
        r.add("FREEMAIL_SENDER", "Sent from a free webmail provider", dom)

    intel = lookup(dom)
    r.data["intel"] = intel
    if not intel:
        r.add("REPUTATION_UNKNOWN", "No reputation record exists. Unknown is not treated as good or bad", dom)
        return r
    src = f"{dom} [{intel['verification']}: {intel['source']}]"
    if intel["reputation"] == "malicious":
        r.add("SENDER_BAD_REPUTATION", "The sender domain is recorded as malicious", src)
    elif intel["reputation"] == "suspicious":
        r.add("SENDER_SUSPICIOUS_REPUTATION", "The sender domain is recorded as suspicious", src)
    elif intel["reputation"] == "benign":
        r.add("REPUTATION_KNOWN_GOOD", "The sender domain is a known, established sender", src)
    age = intel["age_days"]
    if age is not None and age < cfg["new_domain_days"]:
        r.add("SENDER_NEW_DOMAIN", f"The sender domain was registered {age} days before the record", src)
    elif age is not None and age < cfg["young_domain_days"]:
        r.add("SENDER_YOUNG_DOMAIN", f"The sender domain is only {age} days old", src)
    return r
