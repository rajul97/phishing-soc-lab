"""Run every test suite in parallel, one process per suite, and write a report that includes any failure.

  python scripts/run_tests.py                 run and report
  python scripts/run_tests.py --update-lock   accept the current verdicts as the regression reference, then run
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
OUT = ROOT / "reports" / "test_results"
SUITES = {
    "Module 1: header analysis": ("Unit", "tests/unit/test_m01_headers.py"), "Module 2: sender reputation": ("Unit", "tests/unit/test_m02_sender.py"),
    "Module 3: URL and domain": ("Unit", "tests/unit/test_m03_urls.py"), "Module 4: attachments": ("Unit", "tests/unit/test_m04_attachments.py"),
    "Module 5: threat intelligence": ("Unit", "tests/unit/test_m05_intel.py"), "Module 6: detection engine": ("Unit", "tests/unit/test_m06_engine.py"),
    "Module 7: SOC workflow": ("Unit", "tests/unit/test_m07_workflow.py"), "Module 8: false positives": ("Integration", "tests/integration/test_m08_evaluation.py"),
    "Module 9: dashboard": ("Dashboard", "tests/dashboard/test_dashboard.py"), "Module 10: reports": ("Integration", "tests/integration/test_m10_reports.py"),
    "Module 9: every incident page": ("Dashboard", "tests/dashboard/test_every_incident.py"),
    "SQLite database": ("Integration", "tests/integration/test_database.py"), "Dataset rules": ("Data validation", "tests/data_validation/test_datasets.py"),
    "M365 scenario": ("End to end", "tests/end_to_end/test_scenario.py"), "Regression lock": ("Regression", "tests/regression/test_regression.py"),
}


def update_lock() -> None:
    from app.modules.data import load
    from app.modules.evaluation import predict
    rows = predict(load("emails") + load("false_positives"))
    (ROOT / "tests/regression/verdicts.json").write_text(
        json.dumps({r["record_id"]: [r["predicted"], r["score"]] for r in rows}, indent=0) + "\n", encoding="utf-8", newline="\n")


def run(item: tuple) -> dict:
    name, (kind, path) = item
    with tempfile.TemporaryDirectory() as d:
        xml = Path(d) / "r.xml"
        p = subprocess.run([sys.executable, "-B", "-m", "pytest", path, "-q", f"--junitxml={xml}"], cwd=ROOT, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", env={**os.environ, "PYTHONUTF8": "1"})
        base = {"suite": name, "kind": kind, "file": path, "exit_code": p.returncode}
        if not xml.exists():
            return {**base, "total": 0, "passed": 0, "failed": 1, "skipped": 0, "seconds": 0, "failures": [{"test": path, "message": (p.stdout + p.stderr)[-800:]}]}
        s = next(ET.parse(xml).getroot().iter("testsuite"))
        n, bad, skip = int(s.get("tests")), int(s.get("failures")) + int(s.get("errors")), int(s.get("skipped"))
        fails = [{"test": c.get("name"), "message": (x.get("message") or "")[:400]} for c in s.iter("testcase") for x in [*c.findall("failure"), *c.findall("error")]]
        return {**base, "total": n, "passed": n - bad - skip, "failed": bad, "skipped": skip, "seconds": round(float(s.get("time")), 2), "failures": fails}


def main() -> int:
    if "--update-lock" in sys.argv:
        update_lock()
    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=max(2, min(6, (os.cpu_count() or 4) // 2))) as pool:
        res = list(pool.map(run, SUITES.items()))
    total = {k: sum(r[k] for r in res) for k in ("total", "passed", "failed", "skipped")}
    total["wall_seconds"] = round(time.perf_counter() - start, 1)
    lines = ["# Test results", "", f"**{total['total']} tests: {total['passed']} passed, {total['failed']} failed, {total['skipped']} skipped** in {total['wall_seconds']} s.",
             f"Python {sys.version.split()[0]} on {sys.platform}. Written by `python scripts/run_tests.py`.", "",
             "| Suite | Type | Total | Passed | Failed | Skipped | Time (s) |", "|" + " --- |" * 7]
    lines += [f"| {r['suite']} | {r['kind']} | {r['total']} | {r['passed']} | {r['failed']} | {r['skipped']} | {r['seconds']} |" for r in res]
    lines += ["", "## Failure details", ""]
    fails = [f"- **{r['suite']}** `{f['test']}`: {f['message']}" for r in res for f in r["failures"]]
    lines += fails or ["No test failed in this run."]
    lines += ["", "Passing tests show that the software behaves as specified. They do not mean every email is classified correctly: "
              "known detection mistakes are listed in `reports/performance/DETECTION_PERFORMANCE.md`."]
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "TEST_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    (OUT / "results.json").write_text(json.dumps({"totals": total, "suites": res}, indent=1) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))
    return 1 if total["failed"] or any(r["exit_code"] for r in res) else 0


if __name__ == "__main__":
    raise SystemExit(main())
