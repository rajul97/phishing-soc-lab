"""Module 8: measure the engine against labelled data. Every number comes from actual predictions."""
from __future__ import annotations

from ..detection_engine.engine import analyse_email
from .email_parser import from_record

LABELS = ["phishing", "suspicious", "spam", "legitimate"]
FLAGGED = {"phishing", "suspicious"}


def ratio(a: int, b: int) -> float | None:
    """None, not 0 or 1, when a metric is undefined."""
    return round(a / b, 4) if b else None


def binary(pairs: list[tuple[str, str]], positive: set[str]) -> dict:
    tp = sum(t in positive and p in positive for t, p in pairs)
    fp = sum(t not in positive and p in positive for t, p in pairs)
    fn = sum(t in positive and p not in positive for t, p in pairs)
    tn = len(pairs) - tp - fp - fn
    return {"n": len(pairs), "tp": tp, "fp": fp, "fn": fn, "tn": tn, "accuracy": ratio(tp + tn, len(pairs)),
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn), "f1": ratio(2 * tp, 2 * tp + fp + fn),
            "false_positive_rate": ratio(fp, fp + tn)}


def summarise(rows: list[dict]) -> dict:
    pairs = [(r["expected"], r["predicted"]) for r in rows]
    return {
        "n": len(rows), "phishing_verdict": binary(pairs, {"phishing"}), "flagged_for_analyst": binary(pairs, FLAGGED),
        "four_class_accuracy": ratio(sum(t == p for t, p in pairs), len(pairs)),
        "confusion": {t: {p: sum(x == (t, p) for x in pairs) for p in LABELS} for t in LABELS},
        "errors": [r for r in rows if r["expected"] != r["predicted"]],
    }


def predict(records: list[dict], config: str = "scoring") -> list[dict]:
    out = []
    for r in records:
        a = analyse_email(from_record(r), config)
        out.append({"record_id": r["record_id"], "scenario": r["scenario"], "split": r["split"], "expected": r["expected_classification"],
                    "predicted": a["classification"], "score": a["score"], "confidence": a["confidence"],
                    "codes": [f["code"] for f in a["findings"] if f["strength"] != "info"], "reasoning": r["reasoning"]})
    return out
