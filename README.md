# Phishing Email Investigation & Threat Detection Lab

A working SOC lab that takes a reported email from alert to closed case. It parses the headers, investigates the sender, links and attachments,
correlates indicators, scores the risk, records the evidence and writes the incident report.

![Dashboard overview](evidence/screenshots/01_overview.png)

> **Everything here is synthetic.** The organisation, people, emails and threat intelligence are invented. Domains use reserved names such as
> `.example`, and IP addresses come from documentation ranges. The lab never visits links, opens attachments or sends email.

## Results

Measured by `scripts/build_lab.py` and `scripts/run_tests.py`.

| Measure | Result |
| --- | --- |
| Phishing verdict on held-out emails (n = 65) | Precision 0.92, recall 0.75, F1 0.83 |
| Same emails with the baseline scoring | Precision 1.00, recall 0.44, F1 0.61 |
| Benign look-alike emails called phishing | 0 of 52 (5 were sent for review) |
| Automated tests | 979 passed, 0 failed, 0 skipped |

The lab missed 4 of the 16 held-out phishing emails: two were marked suspicious and two were marked legitimate.
[Every mistake is listed](reports/performance/DETECTION_PERFORMANCE.md). The same author wrote the emails and the rules, so real mail would be harder.

## Quick start

You need Windows with Python 3.11 or later. From the project folder, run:

```powershell
powershell -ExecutionPolicy Bypass -File .\start_dashboard.ps1
```

The first run installs the packages, builds the database and opens the dashboard at `http://localhost:8501`.

<details><summary>Manual set-up (Windows, macOS or Linux)</summary>

```
python -m venv .venv
.venv\Scripts\activate          # macOS or Linux: source .venv/bin/activate
pip install -r requirements.txt
python scripts/build_lab.py
python -m streamlit run app/dashboard/main.py
```

On Windows, keep the project in a short path such as `C:\Projects\phishing-lab`. A deep folder can exceed the 260-character path limit.
Only Windows with Python 3.13 has been tested.
</details>

| Task | Command |
| --- | --- |
| Rebuild datasets, database, reports and metrics | `python scripts/build_lab.py` |
| Run every test and write the report | `python scripts/run_tests.py` |
| Run the Microsoft 365 scenario in the terminal | `python scripts/scenario.py` |

## What it does

| Module | Purpose | Code |
| --- | --- | --- |
| 1. Header analysis | SPF, DKIM, DMARC, routing and header conflicts. Trusts results only from our own gateway | `app/modules/header_analysis.py` |
| 2. Sender reputation | Brand, executive and look-alike impersonation, reply-to mismatch, domain age | `app/modules/sender_reputation.py` |
| 3. URL and domain | Deceptive hosts, homographs, short links, redirects, link text mismatch | `app/modules/url_analysis.py` |
| 4. Attachments | File type, double extensions, hidden characters, signatures, hashes | `app/modules/attachment_analysis.py` |
| 5. Threat intelligence | IOC extraction and lookup, labelled verified, simulated or unknown | `app/modules/threat_intel.py` |
| 6. Detection engine | Combines the evidence into a verdict, score, severity and reasons | `app/detection_engine/engine.py` |
| 7. SOC workflow | Eleven stages with timeline, hashed evidence, notes and a reasoned decision | `app/workflow/investigation.py` |
| 8. False positives | Precision, recall, F1 and confusion matrix from real predictions | `app/modules/evaluation.py` |
| 9. Dashboard | Search, filters, email and incident details, evidence viewer, exports | `app/dashboard/main.py` |
| 10. Reports | Markdown and PDF incident reports | `app/reporting/report.py` |

Built with Python, Streamlit, Pandas, Plotly, SQLite, ReportLab and pytest. The [architecture page](docs/ARCHITECTURE.md) shows how the parts connect.

## How a verdict is reached

Each check produces a finding with a strength (weak, moderate or strong), points and the evidence behind it. The main rules are:

- One indicator can never produce a phishing verdict.
- A phishing verdict needs moderate or strong evidence from two independent sources. The only exception is two strong findings from one source, with some support from another.
- Strong evidence or a malicious intelligence match always reaches an analyst.
- No reputation record means "unknown". It is never treated as safe or as bad.

[Detection methodology](docs/DETECTION_METHODOLOGY.md) explains the scoring and the tuning.

## Worked example: Microsoft 365 verification email

A simulated employee reports an email from `micros0ft.example`. Replies go to a webmail address, SPF and DMARC fail, the link text shows a different site
from its destination, and the attachment is an HTML file posing as a PDF. The user clicked the link.

The lab scores it 100/100, rates it Critical and escalates it to Tier 2.

- [Incident report (PDF)](reports/incidents/INC-2026-9001.pdf) and [Markdown](reports/incidents/INC-2026-9001.md)
- [Output from each investigation stage](evidence/scenario/)
- [Sample .eml](datasets/emails/m365_scenario.eml) for the "Analyse an email" page

## Datasets

| Dataset | Records | Dataset | Records |
| --- | --- | --- | --- |
| Emails | 84 | Attachments | 54 |
| Headers | 55 | Threat intelligence | 61 |
| Senders | 55 | Incidents | 61 |
| URLs | 56 | False positives | 52 |
| Domains | 60 | Evidence | 271 |

Every record has an ID, timestamp, expected classification, reasoning and test labels. The cases are written by hand in `scripts/data_*.py`.
Six intelligence records are real public facts: the EICAR test file hashes and the reserved `example` domains. The rest are simulated.
The evidence records are collected by running the workflow on the incidents.

## Screenshots

| | |
| --- | --- |
| ![Emails](evidence/screenshots/02_emails.png) | ![Incidents](evidence/screenshots/03_incidents.png) |
| ![Evidence viewer](evidence/screenshots/07_evidence_viewer.png) | ![Detection quality](evidence/screenshots/05_detection_quality.png) |

## Optional: VirusTotal

Copy `.env.example` to `.env` and add your key. Lookups run only when you press the button, send only the chosen indicator and never upload files.
Without a key, results come from local intelligence and are labelled simulated. The live service has not been tested: the automated tests use a stand-in.

## Limitations

- Results come from 136 labelled synthetic emails. They show how the rules behave, not how they would perform in a real mailbox.
- The lab reads the SPF, DKIM and DMARC results recorded by the gateway. It does not repeat the DNS or signature checks.
- It is weak against callback scams and replies sent from a genuine, compromised account, because these leave little technical evidence.
- The wording checks are in English only. The look-alike checks cover the six brands in `config/lab.yaml`.
- Domain grouping uses a short suffix list instead of the full Public Suffix List.
- Investigation times are simulated, and the automatic case notes are generated by the workflow.
- The dashboard has no login. It is for one person on their own computer.

## Future improvements

- Compare each message with the sender's usual behaviour to catch compromised accounts.
- Read QR codes and the contents of archives in an isolated sandbox.
- Send alerts to a SIEM such as Microsoft Sentinel or Splunk, with matching detection queries.
- Test against a public phishing corpus that someone else labelled.

## Documentation

[Investigation playbook](docs/PLAYBOOK.md) · [Detection methodology](docs/DETECTION_METHODOLOGY.md) · [Test methodology](docs/TEST_METHODOLOGY.md) ·
[Architecture](docs/ARCHITECTURE.md) · [Test report](reports/test_results/TEST_REPORT.md) · [Interview guide](docs/INTERVIEW_GUIDE.md) ·
[CV description](docs/CV_DESCRIPTION.md) · [Completion report](docs/COMPLETION_REPORT.md)

Released under the [MIT licence](LICENSE).
