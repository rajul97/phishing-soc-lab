"""Scoring rules, tested with constructed findings so that each rule is isolated."""
import pytest

from app.detection_engine.engine import FAMILIES, score, severity_for
from app.modules.common import INFO, STRENGTH, STRONG, WEAK, Finding, scoring_config

CFG = scoring_config("scoring")
FAMILY = {"ATT": "attachment", "URL": "url", "DOMAIN": "domain", "INTEL": "intel", "CONTENT": "content", "SENDER": "sender", "BRAND": "sender",
          "VIP": "sender", "DISPLAY": "sender", "FREEMAIL": "sender", "REPLY": "sender"}
POINTS = list(CFG["points"])


def fam(code):
    return FAMILY.get(code.split("_")[0], "header")


def run(*codes, header=None, spam=()):
    return score([Finding(c, c, family=fam(c)) for c in codes], header or {"dmarc": "pass"}, list(spam), CFG)


@pytest.mark.parametrize("code", POINTS)
def test_no_single_indicator_is_ever_phishing(code):
    v = run(code)
    assert v["classification"] != "phishing"
    if Finding(code, "").strength == WEAK:
        assert v["score"] <= CFG["corroboration"]["single_weak_cap"] and v["classification"] == "legitimate"


@pytest.mark.parametrize("family", FAMILIES)
def test_one_source_alone_is_never_phishing(family):
    v = run(*[c for c in POINTS if fam(c) == family])
    assert v["score"] < CFG["thresholds"]["phishing"]


def test_all_weak_findings_together_are_not_phishing():
    assert run(*[c for c in POINTS if Finding(c, "").strength == WEAK])["classification"] == "suspicious"


@pytest.mark.parametrize("codes", [("BRAND_IMPERSONATION", "SENDER_LOOKALIKE", "URL_LINK_TEXT_MISMATCH"), ("SPF_FAIL", "DMARC_FAIL", "ATT_EXECUTABLE"),
                                   ("INTEL_HIGH", "URL_BRAND_IN_HOST", "CONTENT_CREDENTIAL_REQUEST"), ("ATT_EXECUTABLE", "ATT_DOUBLE_EXTENSION", "CONTENT_URGENCY", "SPF_SOFTFAIL")])
def test_corroborated_evidence_is_phishing(codes):
    assert run(*codes)["classification"] == "phishing"


@pytest.mark.parametrize("code", [c for c in POINTS if Finding(c, "").strength == STRONG])
def test_strong_evidence_always_reaches_an_analyst(code):
    assert run(code)["classification"] == "suspicious"


def test_known_good_reduces_weak_but_not_strong_evidence():
    good = Finding("REPUTATION_KNOWN_GOOD", "", family="sender")
    f = [Finding(c, c, family=fam(c)) for c in ("CONTENT_URGENCY", "URL_SHORTENER")]
    assert score(f + [good], {"dmarc": "pass"}, [], CFG)["score"] == 1
    assert score(f + [good], {"dmarc": "fail"}, [], CFG)["score"] == 11
    strong = [*f, Finding("ATT_EXECUTABLE", "", family="attachment")]
    assert score(strong + [good], {"dmarc": "pass"}, [], CFG)["score"] == score(strong, {"dmarc": "pass"}, [], CFG)["score"]


def test_mailing_list_discount_applies_only_to_checks_that_lists_break():
    plain = run("SPF_FAIL", "DMARC_FAIL")["score"]
    listed = run("SPF_FAIL", "DMARC_FAIL", header={"dmarc": "fail", "list_id": "<x>"})["score"]
    assert listed < plain
    assert run("ATT_EXECUTABLE", "URL_IP_HOST", header={"dmarc": "fail", "list_id": "<x>"})["score"] == run("ATT_EXECUTABLE", "URL_IP_HOST")["score"]


def test_correlation_adds_points_and_explains_itself():
    v = run("CONTENT_PAYMENT_CHANGE", "REPLY_TO_MISMATCH")
    assert v["score"] == 14 + 12 + 16 and any("diverted replies" in n for n in v["notes"])


def test_bulk_wording():
    assert run(spam=("unsubscribe", "50% off"))["classification"] == "spam"
    assert run(spam=("unsubscribe",))["classification"] == "legitimate"


@pytest.mark.parametrize("n,name", [(0, "Informational"), (9, "Informational"), (10, "Low"), (24, "Low"), (25, "Medium"), (49, "Medium"), (50, "High"), (74, "High"), (75, "Critical"), (100, "Critical")])
def test_severity_boundaries(n, name):
    assert severity_for(n, CFG) == name


def test_score_limits():
    assert run(*POINTS)["score"] == 100 and run()["score"] == 0


def test_every_scored_code_has_a_strength_and_both_configs_agree_on_points():
    assert set(scoring_config("scoring_baseline")["points"]) == set(POINTS)
    assert {c for c, s in STRENGTH.items() if s != INFO} <= set(POINTS)
