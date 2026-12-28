import pytest
import requests

from app.modules import threat_intel as ti
from app.modules import virustotal as vt
from app.modules.data import load

ROWS = load("threat_intelligence")


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r["record_id"])
def test_every_record_is_found_with_its_source(row):
    hit = ti.lookup(ti.refang(row["indicator"].upper() if row["ioc_type"] in ("domain", "hash", "email") else row["indicator"]))
    assert (hit["verdict"], hit["verification"], hit["source"]) == (row["verdict"], row["verification"], row["source"])
    assert ti.ioc_type(row["indicator"]) == row["ioc_type"]


@pytest.mark.parametrize("value", ["never-seen.example", "192.0.2.200", "0" * 64, "x@never-seen.example", "https://never-seen.example/a"])
def test_unknown_stays_unknown(value):
    hit = ti.lookup(value)
    assert hit["verdict"] == hit["verification"] == "unknown" and hit["source"] == "no local record"


def test_defanged_input_matches():
    assert ti.lookup("hxxps://secure-docs-login[.]example/m365")["verdict"] == "malicious"


def test_verified_references_never_add_risk():
    r = ti.correlate([{"indicator": x["indicator"], "seen_in": "test"} for x in ROWS if x["verification"] == "verified"])
    assert r.codes == set() and len(r.findings) == 6


def test_own_domain_is_never_an_indicator():
    found = ti.extract_iocs({"from_address": "a@harbourline.example", "from_domain": "harbourline.example", "sender_ip": "192.0.2.1"},
                            [{"href": "https://intranet.harbourline.example/x"}], [])
    assert {i["type"] for i in found} == {"ip", "url"}


class Reply:
    def __init__(self, code=200, stats=None):
        self.status_code, self.stats = code, stats

    def json(self):
        return {"data": {"attributes": {"last_analysis_stats": self.stats}}} if self.stats is not None else {}


class Session:
    """Stands in for VirusTotal. No request leaves this computer."""
    def __init__(self, reply):
        self.reply, self.calls = reply, []

    def get(self, url, headers, timeout):
        self.calls.append((url, headers))
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def test_vt_without_key_uses_labelled_simulation(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    s = Session(Reply())
    r = vt.lookup("micros0ft.example", session=s)
    assert r["label"] == "SIMULATED" and not r["live"] and not s.calls


@pytest.mark.parametrize("stats,verdict", [({"malicious": 5}, "malicious"), ({"malicious": 1}, "suspicious"), ({"suspicious": 1}, "suspicious"), ({"harmless": 60}, "no detections")])
def test_vt_live_verdicts(stats, verdict):
    s = Session(Reply(stats=stats))
    r = vt.lookup("0" * 64, session=s, api_key="test-key")
    assert r["verdict"] == verdict and r["live"] and s.calls[0][0].endswith("/files/" + "0" * 64)


@pytest.mark.parametrize("reply", [Reply(429), Reply(401), Reply(200), requests.ConnectionError("offline")])
def test_vt_failure_falls_back_and_says_why(reply):
    r = vt.lookup("micros0ft.example", session=Session(reply), api_key="secret-value")
    assert not r["live"] and r["reason"] and "secret-value" not in str(r)


def test_vt_no_report_is_unknown():
    assert vt.lookup("new.example", session=Session(Reply(404)), api_key="k")["verdict"] == "unknown"
