import pytest

from app.modules.data import expected, load
from app.modules.sender_reputation import analyse_sender

ROWS = load("senders")


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r["record_id"])
def test_sender_findings(row):
    r = analyse_sender(row["display_name"], row["address"], row["reply_to"], row["return_path"])
    assert r.codes == expected(row), row["reasoning"]


def test_unknown_reputation_is_stated_and_never_scored():
    r = analyse_sender("Someone", "a@never-seen.example")
    assert "REPUTATION_UNKNOWN" in {f.code for f in r.findings} and r.codes == set() and r.data["intel"] is None


def test_domain_age_is_reported_only_from_a_record():
    record = dict(domain="x.example", reputation="unknown", source="test", verification="simulated", age_days=5)
    assert "SENDER_NEW_DOMAIN" in analyse_sender("", "a@x.example", lookup=lambda d: record).codes
    assert "SENDER_NEW_DOMAIN" not in analyse_sender("", "a@x.example", lookup=lambda d: {**record, "age_days": None}).codes


@pytest.mark.parametrize("age,code", [(29, "SENDER_NEW_DOMAIN"), (30, "SENDER_YOUNG_DOMAIN"), (89, "SENDER_YOUNG_DOMAIN"), (90, None)])
def test_age_boundaries(age, code):
    rec = dict(domain="x.example", reputation="unknown", source="t", verification="simulated", age_days=age)
    assert analyse_sender("", "a@x.example", lookup=lambda d: rec).codes == ({code} if code else set())
