import hashlib
from datetime import datetime

import pytest

from app.modules.data import load
from app.workflow.investigation import STAGES, adjust_severity, decide, investigate

MAIL = {m["record_id"]: m for m in load("emails") + load("false_positives")}
CASES = [(i, investigate(i, MAIL[i["email_id"]])) for i in load("incidents")]


@pytest.mark.parametrize("row,case", CASES, ids=[i["record_id"] for i, _ in CASES])
def test_investigation_is_complete_and_consistent(row, case):
    assert [t["stage"] for t in case["timeline"]] == [s for s, _ in STAGES]
    times = [datetime.fromisoformat(t["timestamp"]) for t in case["timeline"]]
    assert times == sorted(times) and len(set(times)) == 11
    ids = [e["evidence_id"] for e in case["evidence"]]
    assert len(ids) == len(set(ids)) and {x for t in case["timeline"] for x in t["evidence_ids"]} <= set(ids)
    assert all(hashlib.sha256(e["content"].encode()).hexdigest() == e["sha256"] for e in case["evidence"])
    assert (case["decision"], case["status"], case["decision_reason"]) == decide(case["classification"], row["user_action"], row["asset_criticality"])
    assert bool(case["escalation_reason"]) == (case["status"] == "Escalated")
    assert bool(case["closure_reason"]) == case["status"].startswith("Closed")
    assert len(case["notes"]) == 3
    # When the engine's class matches the true label, the decision must match the playbook answer in the dataset.
    if case["classification"] == row["expected_classification"]:
        assert case["decision"] == row["expected_decision"]


@pytest.mark.parametrize("cls,act,asset,want", [
    ("phishing", "none", "standard", "Contain and close"), ("phishing", "none", "critical", "Escalate to Tier 2"),
    ("phishing", "clicked link", "standard", "Escalate to Tier 2"), ("phishing", "submitted credentials", "critical", "Escalate to Tier 2"),
    ("suspicious", "none", "critical", "Analyst review"), ("spam", "none", "standard", "Close as benign"), ("legitimate", "none", "critical", "Close as benign")])
def test_policy(cls, act, asset, want):
    assert decide(cls, act, asset)[0] == want


def test_submitted_credentials_raise_severity_once():
    assert adjust_severity("High", "phishing", "submitted credentials") == "Critical"
    assert adjust_severity("Critical", "phishing", "submitted credentials") == "Critical"
    assert adjust_severity("High", "phishing", "clicked link") == "High"
