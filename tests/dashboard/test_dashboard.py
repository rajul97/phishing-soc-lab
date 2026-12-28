"""Module 9. Runs the real Streamlit script and works its controls."""
import shutil

import pytest
from streamlit.testing.v1 import AppTest

from app.dashboard import charts
from app.database import db
from app.modules.common import ROOT
from app.modules.evaluation import LABELS


@pytest.fixture(scope="module")
def lab_db(tmp_path_factory):
    if not db.DB_PATH.exists():
        from scripts import build_lab
        build_lab.main()
    copy = tmp_path_factory.mktemp("dash") / "lab.db"  # work on a copy so that a test note never reaches the real database
    shutil.copy(db.DB_PATH, copy)
    return copy


@pytest.fixture
def open_page(lab_db, monkeypatch):
    monkeypatch.setenv("LAB_DB", str(lab_db))
    monkeypatch.delenv("VT_API_KEY", raising=False)

    def go(name):
        at = AppTest.from_file(str(ROOT / "app/dashboard/main.py"), default_timeout=60)
        at.session_state["page"] = name
        at.run()
        assert not at.exception
        return at
    return go


def metric(at, label):
    return next(m.value for m in at.metric if m.label == label)


def test_overview_totals_match_the_database(open_page, lab_db):
    at, count = open_page("Overview"), lambda w: str(db.query(f"SELECT COUNT(*) n FROM {w}", path=lab_db)[0]["n"])
    assert metric(at, "Emails analysed") == count("emails")
    assert metric(at, "Phishing") == count("emails WHERE predicted='phishing'")
    assert metric(at, "Suspicious") == count("emails WHERE predicted='suspicious'")
    assert metric(at, "Legitimate") == count("emails WHERE predicted='legitimate'")
    assert metric(at, "Critical incidents") == count("incidents WHERE severity='Critical'")
    assert metric(at, "High-risk incidents") == count("incidents WHERE severity='High'")


def test_email_search_filters_and_details(open_page):
    at = open_page("Emails")
    at.text_input(key="email_search").set_value("MFA reset").run()
    assert at.caption[0].value == "1 emails" or "1 emails" in [c.value for c in at.caption]
    assert metric(at, "Verdict") == "Phishing"
    at.text_input(key="email_search").set_value("").run()
    at.multiselect(key="email_verdict").set_value(["spam"]).run()
    assert set(at.dataframe[0].value["Verdict"]) == {"spam"}
    at.multiselect(key="email_verdict").set_value([]).run()
    at.slider(key="email_score").set_value((80, 100)).run()
    assert at.dataframe[0].value["Risk score"].min() >= 80


def test_search_treats_symbols_as_text_and_shows_an_empty_state(open_page):
    at = open_page("Emails")
    at.text_input(key="email_search").set_value("(.*[").run()
    assert not at.exception and "No emails match" in at.info[0].value


def test_incident_filter_evidence_and_note(open_page, lab_db):
    at = open_page("Incidents")
    assert at.selectbox(key="inc_open").value == "INC-2026-9001" and metric(at, "Severity") == "Critical"
    assert len(at.selectbox(key="ev_open").options) == 12 and "Received:" in at.code[0].value
    at.text_area(key="note_text").set_value("Checked by test")
    next(b for b in at.button if b.label == "Add note").click().run()
    assert any(n["note"] == "Checked by test" for n in db.load_incident("INC-2026-9001", lab_db)["notes"])
    at.multiselect(key="inc_status").set_value(["Escalated"]).run()
    assert set(at.dataframe[0].value["Status"]) == {"Escalated"}


def test_empty_note_is_refused(open_page):
    at = open_page("Incidents")
    next(b for b in at.button if b.label == "Add note").click().run()
    assert "Write a note" in at.error[0].value


def test_downloads_are_offered(open_page):
    labels = {d.label for d in open_page("Incidents").get("download_button")}
    assert {"Export list as CSV", "PDF report", "Markdown report", "Case data (JSON)"} <= labels


def test_indicator_search_accepts_defanged_text(open_page):
    at = open_page("Indicators")
    at.text_input(key="ioc_search").set_value("micros0ft[.]example").run()
    assert len(at.dataframe[0].value) >= 2 and all("[.]" in v for v in at.dataframe[0].value["Indicator"])


def test_quality_page_shows_saved_metrics(open_page):
    at = open_page("Detection quality")
    assert metric(at, "Recall") == "0.75" and metric(at, "Precision") == "0.92"


def test_analyse_page_sample_paste_lookup_and_bad_input(open_page):
    at = open_page("Analyse an email")
    at.toggle(key="sample").set_value(True).run()
    assert metric(at, "Verdict") == "Phishing"
    at.button(key="vt_go").click().run()
    assert any("Provider: local lab intelligence" in t.value for t in at.text)
    at.toggle(key="sample").set_value(False).run()
    at.text_area(key="paste").set_value("just some words").run()
    assert "No email headers" in at.error[0].value


def test_charts():
    assert charts.confusion({t: {p: 1 for p in LABELS} for t in LABELS}, LABELS).data
    assert list(charts.hbar(["a"], [18.0]).data[0].text) == ["18"]


def test_csv_export_disarms_formulas(open_page):
    """Email fields are attacker-controlled, so a cell such as =cmd() must not run in a spreadsheet."""
    import re
    src = (ROOT / "app/dashboard/main.py").read_text(encoding="utf-8")
    ns = {}
    import pandas as pd
    exec("import pandas as pd\n" + re.search(r"def csv\(.*?\n\n\n", src, re.S).group(0), ns)
    out = ns["csv"](pd.DataFrame({"s": ["=1+1", "@x", "ok"], "n": [1, 2, 3]})).decode("utf-8-sig")
    assert "'=1+1" in out and "'@x" in out and "\nok" in out.replace("\r", "")
