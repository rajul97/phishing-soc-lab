"""Module 3: static URL and domain investigation. URLs are parsed as text and never requested."""
from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import parse_qsl, unquote, urlsplit

from . import domain_intel
from .common import (ModuleResult, decode_idn, email_domain, is_ip, lab_config, lookalike_of, official_domains,
                     registered_domain, same_org)

CREDENTIAL_WORDS = re.compile(
    r"\b(log-?in|sign-?in|verify|verification|password|credential|authenticate|re-?activate|unlock|webmail|sso)\b", re.I)
EXECUTABLE_EXT = re.compile(r"\.(exe|scr|js|vbs|hta|msi|bat|cmd|ps1|iso|img|lnk|jar|zip|rar|7z|docm|xlsm)$", re.I)
SAFE_SCHEMES = {"http", "https"}


def entropy(s: str) -> float:
    return -sum(c / len(s) * math.log2(c / len(s)) for c in Counter(s).values()) if s else 0.0


def looks_random(label: str) -> bool:
    label = label.replace("-", "")
    if len(label) < 10:
        return False
    vowels, digits = sum(c in "aeiou" for c in label), sum(c.isdigit() for c in label)
    return entropy(label) >= 3.0 and (vowels / len(label) < 0.2 or digits / len(label) >= 0.3)


def analyse_domain(host: str, lookup=domain_intel.lookup) -> ModuleResult:
    host = (host or "").strip().strip(".").lower()
    dom = registered_domain(host)
    r = ModuleResult("domain", data={"host": host, "registered_domain": dom, "unicode": decode_idn(dom)})
    if not dom or "." not in dom and not is_ip(dom):
        r.add("INVALID_INPUT", "This is not a valid domain", host)
        return r
    if is_ip(dom):
        return r
    hit = lookalike_of(dom)
    label = dom.split(".")[0]
    if hit and hit[1] == "homograph":
        r.add("DOMAIN_HOMOGRAPH", f"Look-alike characters imitate {hit[0]}", f"{dom} displays as {decode_idn(dom)}")
    elif hit:
        r.add("DOMAIN_LOOKALIKE", f"The domain imitates {hit[0]} ({hit[1]})", dom)
    if not dom.startswith("xn--") and looks_random(label):
        r.add("DOMAIN_RANDOM", "The domain name looks machine-generated", f"{label} entropy={entropy(label):.2f}")
    if not dom.startswith("xn--") and label.count("-") >= 3:
        r.add("DOMAIN_MANY_HYPHENS", "The domain chains several words with hyphens", dom)
    intel = lookup(dom)
    r.data["intel"] = intel
    if not intel:
        r.add("REPUTATION_UNKNOWN", "No reputation record exists. Unknown is not treated as good or bad", dom)
        return r
    cfg, src = lab_config(), f"{dom} [{intel['verification']}: {intel['source']}]"
    if intel["reputation"] == "malicious":
        r.add("DOMAIN_BAD_REPUTATION", "The domain is recorded as malicious", src)
    elif intel["reputation"] == "suspicious":
        r.add("DOMAIN_SUSPICIOUS_REPUTATION", "The domain is recorded as suspicious", src)
    elif intel["reputation"] == "benign":
        r.add("REPUTATION_KNOWN_GOOD", "The domain is known and established", src)
    age = intel["age_days"]
    if age is not None and age < cfg["new_domain_days"]:
        r.add("DOMAIN_NEW", f"The domain was registered {age} days before the record", src)
    elif age is not None and age < cfg["young_domain_days"]:
        r.add("DOMAIN_YOUNG", f"The domain is only {age} days old", src)
    return r


def analyse_url(url: str, text: str = "", redirect_chain: list[str] | None = None) -> ModuleResult:
    """Inspect URL structure. `redirect_chain` is recorded metadata; it is never collected live."""
    url = (url or "").strip()
    r = ModuleResult("url", data={"url": url, "link_text": text, "redirect_chain": redirect_chain or []})
    scheme = url.split(":", 1)[0].lower() if ":" in url else ""
    if scheme in ("javascript", "data", "vbscript", "file"):
        r.add("URL_DANGEROUS_SCHEME", f"A {scheme}: link runs or embeds content instead of opening a website", url[:80])
        return r
    if scheme in ("mailto", "tel"):
        return r
    try:
        p = urlsplit(url)
        host, port = (p.hostname or "").rstrip("."), p.port
    except ValueError:
        r.add("INVALID_INPUT", "The URL cannot be parsed", url)
        return r
    if scheme not in SAFE_SCHEMES or not host:
        r.add("INVALID_INPUT", "This is not a complete http(s) URL", url)
        return r
    dom, cfg = registered_domain(host), lab_config()
    r.data.update(host=host, registered_domain=dom, scheme=scheme, port=port, path=p.path, query=p.query)

    if is_ip(host):
        r.add("URL_IP_HOST", "The link points to a raw IP address instead of a named site", host)
    if dom in cfg["shortener_domains"]:
        r.add("URL_SHORTENER", "A URL shortener hides the destination", dom)
    if p.username is not None:
        r.add("URL_USERINFO", "Text before '@' disguises the real host", f"shown={p.username} real={host}")
    if not is_ip(host) and dom not in official_domains():
        sub = host[: -len(dom)].strip(".")
        brand = next((b for b in (d.split(".")[0] for d in sorted(official_domains()))
                      if b in re.split(r"[.\-_]", sub)), None)
        if brand:
            r.add("URL_BRAND_IN_HOST", f"'{brand}' appears as a subdomain of an unrelated site", host)
    if not is_ip(host) and host[: -len(dom)].count(".") >= 3:
        r.add("URL_EXCESSIVE_SUBDOMAINS", "Many subdomains push the real domain out of view", host)
    if port and port not in (80, 443):
        r.add("URL_NONSTANDARD_PORT", "The link uses an unusual port", str(port))
    if scheme == "http":
        r.add("URL_NOT_HTTPS", "The link is not encrypted", url)
    if re.search(r"%25[0-9a-f]{2}", url, re.I) or len(re.findall(r"%[0-9a-f]{2}", p.path, re.I)) >= 4:
        r.add("URL_ENCODING", "Heavy or double percent-encoding hides part of the link", p.path[:80])
    if len(url) > 180:
        r.add("URL_LONG", "The URL is unusually long", f"{len(url)} characters")
    if CREDENTIAL_WORDS.search(re.sub(r"[_/.\-]", " ", unquote(p.path)) + " " + unquote(p.path)) \
            and dom not in official_domains():
        r.add("URL_CREDENTIAL_PATH", "The path contains sign-in or verification wording", p.path)
    if EXECUTABLE_EXT.search(p.path):
        r.add("URL_EXECUTABLE_DOWNLOAD", "The link downloads an executable, script, archive or macro file", p.path)
    for key, value in parse_qsl(p.query):
        inner = unquote(value)
        if re.match(r"https?://", inner, re.I) and not same_org(urlsplit(inner).hostname or "", host):
            r.add("URL_OPEN_REDIRECT", "A parameter forwards the visitor to another site", f"{key}={inner}")
            break
    if re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", unquote(p.query + " " + p.fragment)):
        r.add("URL_RECIPIENT_IN_LINK", "The recipient's address is embedded in the link, as in targeted sign-in lures",
              unquote(p.query or p.fragment)[:80])
    shown = re.search(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})", (text or "").strip(), re.I)
    if shown and not email_domain(text or "") and not same_org(shown.group(1), host):
        r.add("URL_LINK_TEXT_MISMATCH", "The visible link text shows a different site from the real destination",
              f"shown={shown.group(1)} real={host}")
    chain = [urlsplit(u).hostname or "" for u in redirect_chain or []]
    if chain and not same_org(chain[-1], host):
        r.add("URL_REDIRECT_CROSS_DOMAIN", "Recorded redirect metadata ends on a different domain",
              " -> ".join([host, *chain]))
    return r
