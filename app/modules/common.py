"""Shared types, configuration and domain helpers used by every module."""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "config"
DATASETS = ROOT / "datasets"

WEAK, MODERATE, STRONG, INFO = "weak", "moderate", "strong", "info"

# Strength expresses how much a finding can prove alone. Points live in config/scoring.yaml.
STRENGTH: dict[str, str] = {
    **dict.fromkeys(
        """SPF_FAIL DMARC_FAIL UNTRUSTED_AUTH_RESULTS MULTIPLE_FROM REPLY_TO_MISMATCH SENDER_NEW_DOMAIN
        SENDER_SUSPICIOUS_REPUTATION URL_IP_HOST URL_USERINFO URL_BRAND_IN_HOST URL_LINK_TEXT_MISMATCH
        URL_EXECUTABLE_DOWNLOAD DOMAIN_NEW DOMAIN_SUSPICIOUS_REPUTATION ATT_DISK_IMAGE ATT_HTML ATT_MACRO
        ATT_MIME_MISMATCH ATT_ENCRYPTED_ARCHIVE INTEL_MEDIUM CONTENT_CREDENTIAL_REQUEST
        CONTENT_PAYMENT_CHANGE CONTENT_GIFT_CARD""".split(), MODERATE),
    **dict.fromkeys(
        """BRAND_IMPERSONATION DISPLAY_ADDRESS_MISMATCH VIP_IMPERSONATION SENDER_LOOKALIKE
        SENDER_BAD_REPUTATION URL_DANGEROUS_SCHEME DOMAIN_HOMOGRAPH DOMAIN_LOOKALIKE DOMAIN_BAD_REPUTATION
        ATT_EXECUTABLE ATT_SCRIPT ATT_DOUBLE_EXTENSION ATT_RTLO ATT_KNOWN_BAD_HASH INTEL_HIGH""".split(), STRONG),
    **dict.fromkeys("REPUTATION_UNKNOWN REPUTATION_KNOWN_GOOD INVALID_INPUT INTEL_REFERENCE LIST_CONTEXT".split(), INFO),
}


@dataclass
class Finding:
    """One explainable observation. `code` is the stable key used for scoring and tests."""
    code: str
    detail: str
    evidence: str = ""
    family: str = ""

    @property
    def strength(self) -> str:
        return STRENGTH.get(self.code, WEAK)

    def to_dict(self) -> dict:
        return {**asdict(self), "strength": self.strength}


@dataclass
class ModuleResult:
    module: str
    findings: list[Finding] = field(default_factory=list)
    data: dict = field(default_factory=dict)

    def add(self, code: str, detail: str, evidence: str = "", family: str | None = None) -> None:
        self.findings.append(Finding(code, detail, str(evidence), family or self.module))

    @property
    def codes(self) -> set[str]:
        """Codes that carry risk (informational notes excluded)."""
        return {f.code for f in self.findings if f.strength != INFO}

    @property
    def risk(self) -> str:
        """Stand-alone module view: a single weak signal never rises above 'low'."""
        s = [f.strength for f in self.findings]
        if STRONG in s or s.count(MODERATE) >= 2:
            return "high"
        if MODERATE in s or s.count(WEAK) >= 3:
            return "medium"
        return "low" if WEAK in s else "none"

    def to_dict(self) -> dict:
        return {"module": self.module, "risk": self.risk, "data": self.data,
                "findings": [f.to_dict() for f in self.findings]}


@lru_cache(maxsize=None)
def lab_config() -> dict:
    return yaml.safe_load((CONFIG / "lab.yaml").read_text(encoding="utf-8"))


@lru_cache(maxsize=None)
def scoring_config(name: str = "scoring") -> dict:
    return yaml.safe_load((CONFIG / f"{name}.yaml").read_text(encoding="utf-8"))


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def registered_domain(host: str) -> str:
    """Organisational domain. Uses a short suffix list, not the full Public Suffix List."""
    host = (host or "").strip().strip(".").lower()
    if not host or is_ip(host):
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    n = 3 if ".".join(parts[-2:]) in lab_config()["multi_part_suffixes"] else 2
    return ".".join(parts[-n:])


def email_domain(address: str) -> str:
    return address.rsplit("@", 1)[1].strip("<> ").lower() if "@" in (address or "") else ""


def same_org(a: str, b: str) -> bool:
    return bool(a and b) and registered_domain(a) == registered_domain(b)


def official_domains() -> set[str]:
    return {d for b in lab_config()["brands"].values() for d in b["domains"]}


_CONFUSABLE = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s", "ԁ": "d", "ո": "n",
    "ο": "o", "α": "a", "ν": "v", "ı": "i", "ɡ": "g", "ł": "l", "ø": "o"})
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t"})


def decode_idn(host: str) -> str:
    """Decode xn-- labels for display and comparison; undecodable labels stay as they are."""
    out = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        out.append(label)
    return ".".join(out)


def ascii_skeleton(text: str) -> str:
    text = text.lower().translate(_CONFUSABLE)
    return "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))


def edit_distance(a: str, b: str) -> int:
    """Optimal string alignment distance (a transposition counts as one edit)."""
    d = [[i + j if i * j == 0 else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            d[i][j] = min(d[i-1][j] + 1, d[i][j-1] + 1, d[i-1][j-1] + (a[i-1] != b[j-1]))
            if i > 1 and j > 1 and a[i-1] == b[j-2] and a[i-2] == b[j-1]:
                d[i][j] = min(d[i][j], d[i-2][j-2] + 1)
    return d[-1][-1]


def lookalike_of(host: str) -> tuple[str, str] | None:
    """Return (official domain, technique) when a registered domain imitates a protected one."""
    dom = registered_domain(host)
    if not dom or is_ip(dom) or dom in official_domains():
        return None
    shown = decode_idn(dom)
    label = shown.split(".")[0]
    skeleton = ascii_skeleton(label)
    folded = skeleton.translate(_LEET).replace("rn", "m").replace("vv", "w")
    for official in sorted(official_domains()):
        brand = official.split(".")[0]
        if any(ord(c) > 127 for c in label) and brand in skeleton:
            return official, "homograph"
        if folded == brand or (skeleton != brand and edit_distance(skeleton, brand) == 1 and len(brand) >= 6):
            return official, "typosquat"
        if brand in re.split(r"[-_]", folded) or (len(brand) >= 8 and brand in folded):
            return official, "brand-embedded"
    return None


def defang(value: str) -> str:
    """Make an indicator non-clickable for reports."""
    return re.sub(r"^http", "hxxp", value, flags=re.I).replace(".", "[.]").replace("@", "[@]")
