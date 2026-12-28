# Project completion report

28 December 2026

## Checklist

| Requirement | Status | Evidence |
| --- | --- | --- |
| All 10 modules implemented and running | Met | Module table in the [README](../README.md) |
| At least 50 meaningful records in each dataset | Met | 52 to 271 records. Checked by `tests/data_validation` |
| All automated tests executed | Met | [979 passed, 0 failed, 0 skipped](../reports/test_results/TEST_REPORT.md) |
| Failures fixed or documented | Met | [Bugs fixed](TEST_METHODOLOGY.md#bugs-found-while-building) and [detection mistakes](../reports/performance/DETECTION_PERFORMANCE.md) |
| Dashboard, search and filtering work | Met | Dashboard tests and [screenshots](../evidence/screenshots/) |
| Investigation workflow works | Met | 62 investigations, 11 stages each |
| Markdown and PDF reports generate | Met | Both formats tested for 61 incidents. [Samples](../reports/incidents/) |
| SQLite database works | Met | Database tests |
| Documentation complete | Met | `docs/` |
| No hardcoded secrets or real personal data | Met | Automated scan for secrets, and only reserved domains and IP addresses in the datasets. The licence names the author |
| Results reproducible | Met | A second build gave identical committed files, except test timings |

## Measured performance (phishing verdict, 65 held-out emails)

| Scoring | Precision | Recall | F1 | Accuracy | False-positive rate |
| --- | --- | --- | --- | --- | --- |
| Baseline | 1.00 | 0.44 | 0.61 | 0.86 | 0.0% |
| Tuned | 0.92 | 0.75 | 0.83 | 0.92 | 2.0% |

The holdout contains 16 phishing emails, so one email changes recall by about 6 points.

## Not done or not verified

| Item | Reason |
| --- | --- |
| Live VirusTotal lookups | They need an API key. The code was tested with a stand-in, not with the real service |
| macOS, Linux and other Python versions | Only Windows with Python 3.13 was tested |
| Real-world detection performance | All data is synthetic |
| Publishing to GitHub | Left for the owner to review and push |
