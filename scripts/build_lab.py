"""Build everything from the hand-written cases: datasets, database, scenario, reports and measured performance."""
from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.database import db  # noqa: E402
from app.detection_engine.engine import analyse_email  # noqa: E402
from app.modules.data import load  # noqa: E402
from app.modules.email_parser import from_record  # noqa: E402
from app.modules.evaluation import LABELS, predict, summarise  # noqa: E402
from app.reporting.report import to_markdown, to_pdf  # noqa: E402
from app.workflow.investigation import investigate  # noqa: E402
from scripts import generate_datasets, scenario  # noqa: E402

PERF = ROOT / "reports" / "performance"


def measure() -> dict:
    data = {"emails": load("emails"), "false_positives": load("false_positives")}
    out: dict = {"note": "Computed from engine predictions on synthetic data. Not an estimate of real-world performance."}
    for config in ("scoring_baseline", "scoring"):
        rows = {(name, split): predict([r for r in recs if r["split"] == split], config) for name, recs in data.items() for split in ("dev", "holdout")}
        out[config] = {f"{n}/{s}": summarise(v) for (n, s), v in rows.items()}
        for split in ("dev", "holdout"):
            out[config][f"combined/{split}"] = summarise(rows["emails", split] + rows["false_positives", split])
        everything = [r for v in rows.values() for r in v]
        out[config]["combined/all"] = summarise(everything)
        out[config]["confidence_bands"] = [
            {"band": f"{lo}-{hi - 1}", "n": len(b), "correct": sum(r["expected"] == r["predicted"] for r in b)}
            for lo, hi in ((0, 60), (60, 70), (70, 80), (80, 101)) if (b := [r for r in everything if lo <= r["confidence"] < hi])]
    return out


def fmt(v) -> str:
    return "n/a" if v is None else f"{v:.3f}"


def performance_markdown(m: dict) -> str:
    lines = ["# Detection performance", "", m["note"], "",
             "`dev` was used for tuning. `holdout` was scored for the first time after the scoring was frozen and committed.",
             "Both splits were written by the same author, so the holdout result is still likely to be optimistic.", "",
             "## Baseline and tuned scoring", "", "| Data | Scoring | n | Precision | Recall | F1 | Accuracy | FPR | TP | FP | FN | TN |", "|" + " --- |" * 12]
    for title, key in (("Phishing verdict", "phishing_verdict"), ("Flagged for an analyst (phishing or suspicious)", "flagged_for_analyst")):
        lines.append(f"| **{title}** |" + " |" * 11)
        for split in ("combined/dev", "combined/holdout"):
            for cfg, name in (("scoring_baseline", "baseline"), ("scoring", "tuned")):
                b = m[cfg][split][key]
                lines.append(f"| {split} | {name} | {b['n']} | {fmt(b['precision'])} | {fmt(b['recall'])} | {fmt(b['f1'])} | {fmt(b['accuracy'])} | "
                             f"{fmt(b['false_positive_rate'])} | {b['tp']} | {b['fp']} | {b['fn']} | {b['tn']} |")
    lines += ["", "## False-positive dataset (tuned scoring)", "", "| Split | Benign emails | Called phishing | Sent for review | Left alone |", "|" + " --- |" * 5]
    for split in ("dev", "holdout"):
        c = m["scoring"][f"false_positives/{split}"]["confusion"]["legitimate"]
        lines.append(f"| {split} | {sum(c.values())} | {c['phishing']} | {c['suspicious']} | {c['legitimate'] + c['spam']} |")
    for split in ("holdout", "dev"):
        s = m["scoring"][f"combined/{split}"]
        lines += ["", f"## Confusion matrix: {split}, tuned (four-class accuracy {fmt(s['four_class_accuracy'])})", "",
                  "| True label | " + " | ".join(f"Predicted {x}" for x in LABELS) + " |", "|" + " --- |" * 5]
        lines += [f"| {t} | " + " | ".join(str(s["confusion"][t][p]) for p in LABELS) + " |" for t in LABELS]
    lines += ["", "## Is the confidence score useful?", "", "| Confidence | Emails | Correct | Share correct |", "|" + " --- |" * 4]
    lines += [f"| {b['band']} | {b['n']} | {b['correct']} | {b['correct'] / b['n']:.2f} |" for b in m["scoring"]["confidence_bands"]]
    lines += ["", "## Every error with tuned scoring", "", "| Record | Split | Scenario | True | Predicted | Score | Why it was hard |", "|" + " --- |" * 7]
    lines += [f"| {e['record_id']} | {e['split']} | {e['scenario']} | {e['expected']} | {e['predicted']} | {e['score']} | {e['reasoning']} |"
              for e in m["scoring"]["combined/all"]["errors"]]
    return "\n".join(lines) + "\n"


def main() -> None:
    counts = generate_datasets.main()
    mail, fps, incidents = load("emails"), load("false_positives"), load("incidents")
    records = [{**r, "dataset": n} for n, rs in (("emails", mail), ("false_positives", fps), ("scenario", [scenario.EMAIL])) for r in rs]
    times = []
    for r in records:
        t = time.perf_counter()
        r["analysis"] = analyse_email(from_record(r))
        times.append((time.perf_counter() - t) * 1000)
    by_id = {r["record_id"]: r for r in records}
    cases = [investigate(i, by_id[i["email_id"]]) for i in incidents] + [scenario.run()]
    db.rebuild(records, cases)

    # One sample report for each kind of decision, in addition to the scenario.
    out, seen = ROOT / "reports" / "incidents", set()
    for c in cases:
        if c["decision"] not in seen and c["incident_id"] != "INC-2026-9001":
            seen.add(c["decision"])
            (out / f"{c['incident_id']}.md").write_text(to_markdown(c), encoding="utf-8", newline="\n")
            to_pdf(c, out / f"{c['incident_id']}.pdf")

    PERF.mkdir(parents=True, exist_ok=True)
    m = measure()
    (PERF / "metrics.json").write_text(json.dumps(m, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    (PERF / "DETECTION_PERFORMANCE.md").write_text(performance_markdown(m), encoding="utf-8", newline="\n")
    for name, n in counts.items():
        print(f"{name:22}{n:>4} records")
    h = m["scoring"]["combined/holdout"]["phishing_verdict"]
    print(f"incidents investigated {len(cases)}; holdout precision {fmt(h['precision'])} recall {fmt(h['recall'])} F1 {fmt(h['f1'])}")
    print(f"analysis time per email: median {statistics.median(times):.2f} ms, max {max(times):.2f} ms (this machine, this run)")


if __name__ == "__main__":
    main()
