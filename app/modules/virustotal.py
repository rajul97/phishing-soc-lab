"""Optional VirusTotal v3 lookups. Off unless VT_API_KEY is set.

Read-only: it asks for existing reports and never submits a URL or uploads a file. Looking up an indicator still
tells VirusTotal that you searched for it, so it only runs when an analyst asks for it.
"""
from __future__ import annotations

import base64
import os

import requests

from . import threat_intel

BASE = "https://www.virustotal.com/api/v3"
PATHS = {"hash": "files", "domain": "domains", "ip": "ip_addresses", "url": "urls"}


def _fallback(value: str, reason: str) -> dict:
    local = threat_intel.lookup(value)
    label = {"simulated": "SIMULATED", "verified": "VERIFIED LOCAL REFERENCE"}.get(local["verification"], "UNKNOWN")
    return {**local, "provider": "local lab intelligence", "label": label, "live": False, "reason": reason}


def lookup(value: str, session=None, api_key: str | None = None, timeout: int = 10) -> dict:
    key = api_key if api_key is not None else os.getenv("VT_API_KEY", "")
    kind, v = threat_intel.ioc_type(value), threat_intel.normalise(value)
    if kind not in PATHS:
        return _fallback(value, f"VirusTotal has no lookup for type '{kind}'")
    if not key:
        return _fallback(value, "VT_API_KEY is not set")
    ident = base64.urlsafe_b64encode(v.encode()).decode().strip("=") if kind == "url" else v
    try:
        resp = (session or requests).get(f"{BASE}/{PATHS[kind]}/{ident}", headers={"x-apikey": key}, timeout=timeout)
        if resp.status_code == 404:
            return {"indicator": v, "type": kind, "verdict": "unknown", "verification": "unknown",
                    "provider": "VirusTotal", "label": "UNKNOWN", "live": True, "reason": "No report exists"}
        if resp.status_code != 200:
            return _fallback(value, f"VirusTotal returned HTTP {resp.status_code}")
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
    except (requests.RequestException, KeyError, TypeError, ValueError) as exc:
        return _fallback(value, f"VirusTotal lookup failed ({type(exc).__name__})")
    bad, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
    verdict = "malicious" if bad >= 3 else "suspicious" if bad + sus else "no detections"
    return {"indicator": v, "type": kind, "verdict": verdict, "verification": "verified", "provider": "VirusTotal",
            "label": "LIVE", "live": True, "stats": stats, "reason": ""}
