# Architecture

```mermaid
flowchart TD
    A[Dataset record or .eml file] --> B[Email parser]
    B --> C1[Header analysis]
    B --> C2[Sender reputation]
    B --> C3[URL and domain]
    B --> C4[Attachments]
    B --> C5[IOC extraction and intelligence]
    B --> C6[Message wording]
    I[(Local intelligence<br>domains and IOCs)] --> C2 & C3 & C4 & C5
    C1 & C2 & C3 & C4 & C5 & C6 --> D[Detection engine<br>score, verdict, severity]
    S[config/scoring.yaml] --> D
    D --> W[SOC workflow<br>timeline, evidence, decision]
    D --> E[Evaluation<br>precision, recall, F1]
    W --> DB[(SQLite)]
    DB --> UI[Streamlit dashboard]
    W --> R[Markdown and PDF reports]
    VT[VirusTotal<br>optional, on request] -.-> UI
```

## Main design choices

| Choice | Reason |
| --- | --- |
| Every module returns the same `Finding` type | The engine, reports, dashboard and tests all read one format, and every point can be traced to evidence |
| Points and thresholds live in YAML | Scoring can be tuned and reviewed without changing code. The baseline file is kept for comparison |
| The database is derived data | `build_lab.py` can rebuild it at any time. Notes written by an analyst are kept |
| Reports are built from one shared structure | The Markdown and PDF versions cannot disagree |
| URLs and files are treated as text and bytes | Nothing is fetched, rendered or executed. A test fails if URL analysis opens a network connection |

## Handling untrusted input

Email content is controlled by an attacker, so the lab treats it as hostile:

- Links are defanged in reports and lists.
- Hidden and look-alike characters are shown as code points, for example `<U+202E>`.
- CSV exports disarm cells that a spreadsheet would run as formulas.
- SQL uses parameters, and message text is shown as plain text.
- `Authentication-Results` headers from servers we do not trust are ignored and reported.

## Folders

| Folder | Contents |
| --- | --- |
| `app/` | Application code |
| `config/` | Lab environment and scoring |
| `datasets/` | Ten generated datasets |
| `scripts/` | Hand-written cases, build, scenario, tests and screenshots |
| `tests/` | Unit, integration, end-to-end, regression, data validation and dashboard tests |
| `reports/`, `evidence/` | Generated reports, test results, metrics, scenario output and screenshots |
| `data/` | SQLite database, created on first run and not committed |
