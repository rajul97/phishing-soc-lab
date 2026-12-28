# Test methodology

`python scripts/run_tests.py` runs each suite in its own process and writes [TEST_REPORT.md](../reports/test_results/TEST_REPORT.md) and `results.json`.
Failures are always included in the report.

| Type | What it proves |
| --- | --- |
| Unit | Each module returns exactly the findings an analyst expects for every dataset record, and handles malformed input |
| Integration | Metrics, database and reports are correct when modules work together |
| End to end | The Microsoft 365 scenario gives the right outcome through both the dataset and `.eml` routes |
| Dashboard | Totals match the database. Search, filters, evidence, notes, downloads and error messages work |
| Data validation | Every dataset has 50 or more distinct records, all required fields and only reserved domains and IP addresses |
| Regression | Every email keeps its verdict and score, and bugs that were fixed stay fixed |

## Principles

- **Expected findings are written from the scenario**, not copied from program output. The first comparison of 280 module cases found one mismatch, which was a real bug.
- **Tests check software behaviour, not detection quality.** All tests can pass while some emails are misclassified. The regression file records those mistakes openly.
- **Labels are never shown to the engine.** A test changes every label and confirms that the predictions stay the same.
- **The tests can fail.** Ten deliberate bugs were added to a copy of the project, one at a time. The tests caught all ten. This was a one-off check.

## Bugs found while building

| Bug | How it was found | Fix |
| --- | --- | --- |
| A From header with two addresses was read as empty, so the sender was not investigated | Header dataset comparison | Read all addresses and use the first |
| A link to the sender's own domain counted the same fact twice | Code review | Skip domain facts that the sender module already reported |
| A malicious intelligence match could be called legitimate | Development results | Added a minimum verdict of suspicious |
| The dashboard could not start because `app.py` hid the `app` package | Dashboard smoke test | Renamed it to `main.py` |
| Chart labels were cut off | Looking at the screenshots | Enabled automatic margins |

## Changing the rules

After a deliberate scoring change, run `python scripts/build_lab.py` and then `python scripts/run_tests.py --update-lock`. Review the change to `tests/regression/verdicts.json` before committing.
