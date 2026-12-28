"""Open every incident in the running dashboard and compare what is shown with the database."""
import pytest
from streamlit.testing.v1 import AppTest

from app.database import db
from app.modules.common import ROOT

if not db.DB_PATH.exists():
    from scripts import build_lab
    build_lab.main()
ROWS = db.query("SELECT incident_id, classification, score, severity, decision FROM incidents ORDER BY incident_id")


@pytest.fixture(scope="module")
def page():
    at = AppTest.from_file(str(ROOT / "app/dashboard/main.py"), default_timeout=60)
    at.session_state["page"] = "Incidents"
    return at.run()


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r["incident_id"])
def test_incident_page_matches_database(page, row):
    page.selectbox(key="inc_open").set_value(row["incident_id"]).run()
    assert not page.exception
    shown = {m.label: m.value for m in page.metric}
    assert (shown["Verdict"], shown["Risk score"], shown["Severity"]) == (row["classification"].title(), f"{row['score']}/100", row["severity"])
    assert any(row["decision"] in m.value for m in page.markdown)
    timeline = next(d.value for d in page.dataframe if "Stage" in d.value.columns)
    assert len(timeline) == 11
