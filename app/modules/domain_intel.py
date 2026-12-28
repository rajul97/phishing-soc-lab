"""Local domain reputation store. Unknown domains return None: reputation is never guessed."""
from __future__ import annotations

import csv
from functools import lru_cache

from .common import DATASETS, registered_domain


@lru_cache(maxsize=None)
def _table() -> dict[str, dict]:
    path = DATASETS / "domains" / "domains.csv"
    if not path.exists():
        return {}
    with path.open(encoding="utf-8", newline="") as f:
        return {r["domain"]: r for r in csv.DictReader(f)}


def lookup(domain: str) -> dict | None:
    """Return {reputation, age_days|None, source, verification} or None when there is no record."""
    row = _table().get((domain or "").lower()) or _table().get(registered_domain(domain))
    if not row or row["reputation"] == "unknown" and not row["age_days"]:
        return None
    return {"domain": row["domain"], "reputation": row["reputation"], "source": row["source"],
            "verification": row["verification"], "age_days": int(row["age_days"]) if row["age_days"] else None}
