"""Module 8. Metrics are checked against hand-worked values and an independent recount."""
import json

import pytest

from app.modules.common import ROOT
from app.modules.data import load
from app.modules.evaluation import binary, predict, summarise

SAVED = json.loads((ROOT / "reports/performance/metrics.json").read_text(encoding="utf-8"))
KNOWN_ERRORS = {"FPS-013", "FPS-021", "FPS-026", "FPS-028", "FPS-034"}  # documented in DETECTION_PERFORMANCE.md
FPS = predict(load("false_positives"))


@pytest.mark.parametrize("row", FPS, ids=lambda r: r["record_id"])
def test_benign_mail_is_never_called_phishing(row):
    assert row["predicted"] != "phishing"
    assert (row["predicted"] == "suspicious") == (row["record_id"] in KNOWN_ERRORS)


def test_metrics_against_a_hand_worked_example():
    pairs = [("p", "p")] * 6 + [("p", "n")] * 2 + [("n", "p")] * 1 + [("n", "n")] * 11
    m = binary(pairs, {"p"})
    assert (m["tp"], m["fn"], m["fp"], m["tn"]) == (6, 2, 1, 11)
    assert (m["precision"], m["recall"], m["f1"], m["accuracy"], m["false_positive_rate"]) == (0.8571, 0.75, 0.8, 0.85, 0.0833)


def test_undefined_metrics_are_none_and_not_perfect():
    m = binary([("n", "n")] * 5, {"p"})
    assert m["precision"] is None and m["recall"] is None and m["false_positive_rate"] == 0


@pytest.mark.parametrize("config", ["scoring", "scoring_baseline"])
@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_saved_metrics_match_a_fresh_run(config, split):
    rows = [r for n in ("emails", "false_positives") for r in predict([x for x in load(n) if x["split"] == split], config)]
    fresh, saved = summarise(rows), SAVED[config][f"combined/{split}"]
    assert fresh["phishing_verdict"] == saved["phishing_verdict"] and fresh["confusion"] == saved["confusion"]
    assert sum(sum(r.values()) for r in fresh["confusion"].values()) == len(rows)
    assert len(fresh["errors"]) == sum(r["expected"] != r["predicted"] for r in rows)


def test_labels_do_not_influence_predictions():
    rows = load("emails")[:30]
    flipped = [{**r, "expected_classification": "legitimate", "reasoning": "", "test_labels": "", "scenario": "x"} for r in rows]
    assert [r["predicted"] for r in predict(rows)] == [r["predicted"] for r in predict(flipped)]
