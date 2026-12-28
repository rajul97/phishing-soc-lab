"""Dataset loading in one place."""
from __future__ import annotations

import csv
import json

from .common import DATASETS

FILES = {
    "emails": "emails/emails.json", "headers": "headers/headers.json", "senders": "senders/senders.csv",
    "urls": "urls/urls.csv", "domains": "domains/domains.csv", "attachments": "attachments/attachments.csv",
    "threat_intelligence": "threat_intelligence/iocs.csv", "incidents": "incidents/incidents.csv",
    "false_positives": "false_positives/false_positives.json", "evidence": "evidence/evidence.csv",
}


def load(name: str) -> list[dict]:
    path = DATASETS / FILES[name]
    if path.suffix == ".json":
        return json.loads(path.read_text(encoding="utf-8"))
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def expected(row: dict) -> set[str]:
    v = row["expected_findings"]
    return set(v if isinstance(v, list) else filter(None, v.split(";")))
