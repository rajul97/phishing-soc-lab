# Test results

**979 tests: 979 passed, 0 failed, 0 skipped** in 11.9 s.
Python 3.13.17 on win32. Written by `python scripts/run_tests.py`.

| Suite | Type | Total | Passed | Failed | Skipped | Time (s) |
| --- | --- | --- | --- | --- | --- | --- |
| Module 1: header analysis | Unit | 63 | 63 | 0 | 0 | 0.19 |
| Module 2: sender reputation | Unit | 61 | 61 | 0 | 0 | 0.12 |
| Module 3: URL and domain | Unit | 136 | 136 | 0 | 0 | 0.2 |
| Module 4: attachments | Unit | 63 | 63 | 0 | 0 | 0.11 |
| Module 5: threat intelligence | Unit | 79 | 79 | 0 | 0 | 0.28 |
| Module 6: detection engine | Unit | 118 | 118 | 0 | 0 | 0.24 |
| Module 7: SOC workflow | Unit | 69 | 69 | 0 | 0 | 0.31 |
| Module 8: false positives | Integration | 59 | 59 | 0 | 0 | 0.61 |
| Module 9: dashboard | Dashboard | 11 | 11 | 0 | 0 | 5.79 |
| Module 10: reports | Integration | 63 | 63 | 0 | 0 | 5.12 |
| Module 9: every incident page | Dashboard | 62 | 62 | 0 | 0 | 9.54 |
| SQLite database | Integration | 4 | 4 | 0 | 0 | 0.55 |
| Dataset rules | Data validation | 33 | 33 | 0 | 0 | 0.2 |
| M365 scenario | End to end | 18 | 18 | 0 | 0 | 0.19 |
| Regression lock | Regression | 140 | 140 | 0 | 0 | 0.4 |

## Failure details

No test failed in this run.

Passing tests show that the software behaves as specified. They do not mean every email is classified correctly: known detection mistakes are listed in `reports/performance/DETECTION_PERFORMANCE.md`.
