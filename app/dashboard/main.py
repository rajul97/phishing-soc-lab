"""Module 9: SOC dashboard. Run with: streamlit run app/dashboard/main.py"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from dotenv import load_dotenv  # noqa: E402

from app.dashboard import charts  # noqa: E402
from app.database import db  # noqa: E402
from app.detection_engine.engine import analyse_email  # noqa: E402
from app.modules import virustotal  # noqa: E402
from app.modules.common import defang  # noqa: E402
from app.modules.email_parser import from_eml  # noqa: E402
from app.modules.evaluation import LABELS  # noqa: E402
from app.reporting.report import FAMILY_NAMES, to_markdown, to_pdf, visible  # noqa: E402

load_dotenv(ROOT / ".env")
DB = Path(os.getenv("LAB_DB", db.DB_PATH))
SEVERITIES = list(charts.SEVERITY)
PAGES = ["Overview", "Emails", "Incidents", "Indicators", "Detection quality", "Analyse an email"]

st.set_page_config(page_title="Phishing SOC Lab", page_icon=":material/shield:", layout="wide")
st.markdown("<style>.block-container{padding-top:3.2rem;max-width:1320px}[data-testid=stMetricValue]{font-size:1.9rem}</style>", unsafe_allow_html=True)

if not DB.exists():
    with st.spinner("Building the lab database for the first time"):
        from scripts import build_lab
        build_lab.main()


@st.cache_data(show_spinner=False)
def rows(sql: str, stamp: float, path: str) -> pd.DataFrame:
    return pd.DataFrame(db.query(sql, path=path))


def table(sql: str) -> pd.DataFrame:
    return rows(sql, DB.stat().st_mtime, str(DB))


@st.cache_data(show_spinner=False)
def pdf_bytes(case_json: str) -> bytes:
    with tempfile.TemporaryDirectory() as d:
        return to_pdf(json.loads(case_json), Path(d) / "r.pdf").read_bytes()


def plot(fig, key: str) -> None:
    st.plotly_chart(fig, key=key, theme=None, config={"displayModeBar": False})


def nice(col: str) -> str:
    return {"incident_id": "Incident", "email_id": "Email", "score": "Risk score"}.get(col, col.replace("_", " ").capitalize())


def csv(df: pd.DataFrame) -> bytes:
    """Prefix cells that a spreadsheet would run as a formula: email fields are untrusted input."""
    safe = df.map(lambda v: "'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t") else v)
    return safe.to_csv(index=False).encode("utf-8-sig")


def show(df: pd.DataFrame, **kw) -> None:
    st.dataframe(df.map(lambda v: visible(v) if isinstance(v, str) else v), hide_index=True, width="stretch", **kw)


def verdict_line(a: dict) -> None:
    c = st.columns(4)
    c[0].metric("Verdict", a["classification"].title())
    c[1].metric("Risk score", f"{a['score']}/100")
    c[2].metric("Severity", a["severity"])
    c[3].metric("Confidence", f"{a['confidence']}/100", help="A heuristic, not a probability")


def analysis_detail(a: dict, key: str) -> None:
    h = a["header"]
    risky = [f for f in a["findings"] if f["strength"] != "info"]
    tabs = st.tabs(["Why this verdict", "Headers", "Links", "Attachments", "Indicators", "Message"])
    with tabs[0]:
        left, right = st.columns([2, 1], gap="large")
        with left:
            if risky:
                show(pd.DataFrame([{"Finding": f["detail"], "Source": FAMILY_NAMES[f["family"]], "Strength": f["strength"].title(),
                                    "Points": f["points"], "Evidence": f["evidence"]} for f in risky]))
            else:
                st.info("No risk indicators were found.")
            for n in a["notes"]:
                st.caption(n)
        with right:
            pts = {FAMILY_NAMES[k]: v for k, v in a["family_points"].items() if v}
            if pts:
                st.markdown("**Points by source**")
                plot(charts.hbar(list(pts), list(pts.values()), unit="points"), f"{key}-pts")
    with tabs[1]:
        show(pd.DataFrame([{"Header": k, "Value": str(v)} for k, v in {
            "From": f"{h['from_name']} <{h['from_address']}>", "To": h["to"], "Reply-To": h["reply_to"] or "not set", "Return-Path": h["return_path"] or "not set",
            "SPF": h["spf"], "DKIM": h["dkim"], "DMARC": h["dmarc"], "Sender IP": h["sender_ip"] or "not available", "Message-ID": h["message_id"] or "missing",
            "Date": h["date"] or "missing"}.items()]))
        st.markdown("**Mail route, newest hop first**")
        show(pd.DataFrame([{"From server": x["from"], "IP": x["ip"], "Received by": x["by"], "Time": str(x["date"] or "")} for x in h["received"]])
             if h["received"] else pd.DataFrame([{"Route": "No Received headers"}]))
    with tabs[2]:
        if a["urls"]:
            show(pd.DataFrame([{"Link (defanged)": defang(u["data"]["url"]), "Shown as": defang(u["data"]["link_text"]), "Risk": u["risk"].title(),
                                "Findings": "; ".join(f["detail"] for f in u["findings"]) or "None"} for u in a["urls"]]))
            st.caption("Links are analysed as text. This tool never visits them.")
        else:
            st.info("This message has no links.")
    with tabs[3]:
        if a["attachments"]:
            show(pd.DataFrame([{"File": x["data"]["filename"], "Type": x["data"].get("mime_type"), "Bytes": x["data"].get("size"), "Risk": x["risk"].title(),
                                "SHA-256": x["data"].get("sha256"), "Findings": "; ".join(f["detail"] for f in x["findings"]) or "None"} for x in a["attachments"]]))
        else:
            st.info("This message has no attachments.")
    with tabs[4]:
        if a["iocs"]:
            show(pd.DataFrame([{"Indicator (defanged)": defang(i["indicator"]), "Type": i["type"], "Verdict": i["verdict"].title(),
                                "Intelligence": i["verification"].title(), "Confidence": i["confidence"], "Category": i["threat_category"], "Source": i["source"]} for i in a["iocs"]]))
            st.caption("Simulated: synthetic lab intelligence. Verified: a public fact. Unknown: no record, which does not mean safe.")
        else:
            st.info("No external indicators were found.")
    with tabs[5]:
        st.text(f"Subject: {visible(h['subject'])}\n\n{visible(a['body'])}")


def overview() -> None:
    st.title("Overview")
    st.caption("Fictional organisation, synthetic email. All figures are engine predictions stored in the lab database.")
    em, inc, ioc = table("SELECT * FROM emails"), table("SELECT * FROM incidents"), table("SELECT * FROM iocs")
    n = em["predicted"].value_counts()
    m = st.columns(6)
    m[0].metric("Emails analysed", len(em))
    m[1].metric("Phishing", int(n.get("phishing", 0)))
    m[2].metric("Suspicious", int(n.get("suspicious", 0)))
    m[3].metric("Legitimate", int(n.get("legitimate", 0)))
    m[4].metric("Critical incidents", int((inc["severity"] == "Critical").sum()))
    m[5].metric("High-risk incidents", int((inc["severity"] == "High").sum()))
    a, b = st.columns([3, 2], gap="large")
    with a:
        st.subheader("Verdicts by week")
        plot(charts.trend(em), "trend")
    with b:
        st.subheader("Email severity")
        s = em["severity"].value_counts().reindex(SEVERITIES, fill_value=0)
        plot(charts.hbar(SEVERITIES, s.tolist(), [charts.SEVERITY[x] for x in SEVERITIES]), "sev")
    a, b, c = st.columns(3, gap="large")
    with a:
        st.subheader("Incident status")
        s = inc["status"].value_counts()
        plot(charts.hbar(s.index.tolist(), s.tolist(), unit="incidents"), "status")
    with b:
        st.subheader("Matched indicators")
        s = ioc[ioc["verdict"].isin(["malicious", "suspicious"])].drop_duplicates("indicator")["type"].value_counts()
        plot(charts.hbar([x.upper() if x in ("ip", "url") else x.title() for x in s.index], s.tolist(), unit="unique indicators"), "ioc")
    with c:
        st.subheader("Benign test emails")
        fp = em[em["dataset"] == "false_positives"]["predicted"].value_counts()
        vals = [int(fp.get("phishing", 0)), int(fp.get("suspicious", 0)), int(fp.get("legitimate", 0) + fp.get("spam", 0))]
        plot(charts.hbar(["Called phishing", "Sent for review", "Left alone"], vals), "fp")
    st.subheader("Open incidents")
    q = inc[~inc["status"].str.startswith("Closed")].copy()
    q["rank"] = q["severity"].map(SEVERITIES.index)
    show(q.sort_values(["rank", "score"], ascending=[True, False])[["incident_id", "severity", "score", "classification", "status", "user_action", "subject"]]
         .rename(columns=nice), height=300)


def emails() -> None:
    st.title("Emails")
    df = table("SELECT email_id, timestamp, sender, display_name, subject, predicted, expected, score, severity, confidence, dataset FROM emails ORDER BY score DESC, email_id")
    f = st.columns([3, 2, 2, 2])
    text = f[0].text_input("Search", placeholder="Sender, subject or ID", key="email_search")
    verdicts = f[1].multiselect("Verdict", LABELS, key="email_verdict", format_func=str.title)
    sev = f[2].multiselect("Severity", SEVERITIES, key="email_severity")
    lo, hi = f[3].slider("Risk score", 0, 100, (0, 100), key="email_score")
    if text:
        hay = df[["email_id", "sender", "display_name", "subject"]].agg(" ".join, axis=1)
        df = df[hay.str.contains(text.strip(), case=False, regex=False)]
    if verdicts:
        df = df[df["predicted"].isin(verdicts)]
    if sev:
        df = df[df["severity"].isin(sev)]
    df = df[df["score"].between(lo, hi)]
    if df.empty:
        st.info("No emails match these filters. Clear a filter to see more.")
        return
    st.caption(f"{len(df)} emails")
    view = df[["email_id", "timestamp", "sender", "subject", "predicted", "score", "severity"]].copy()
    view["timestamp"] = view["timestamp"].str[:16].str.replace("T", " ")
    show(view.rename(columns={"timestamp": "Received (UTC)", "predicted": "Verdict"}).rename(columns=lambda c: c if "(" in c else nice(c)), height=290)
    st.download_button("Export list as CSV", csv(df), "emails.csv", "text/csv")
    st.divider()
    subj = df.set_index("email_id")["subject"]
    eid = st.selectbox("Open email", df["email_id"].tolist(), format_func=lambda x: f"{x}  {visible(subj[x])}", key="email_open")
    a = json.loads(db.query("SELECT analysis FROM emails WHERE email_id=?", (eid,), DB)[0]["analysis"])
    verdict_line(a)
    true = df.set_index("email_id").loc[eid, "expected"]
    st.caption(f"Lab label: {true}. " + ("The engine agrees." if true == a["classification"] else "The engine got this one wrong."))
    analysis_detail(a, eid)


def incidents() -> None:
    st.title("Incidents")
    df = table("SELECT * FROM incidents ORDER BY score DESC, incident_id")
    f = st.columns([3, 2, 2])
    text = f[0].text_input("Search", placeholder="Incident ID, sender or subject", key="inc_search")
    status = f[1].multiselect("Status", sorted(df["status"].unique()), key="inc_status")
    sev = f[2].multiselect("Severity", SEVERITIES, key="inc_severity")
    if text:
        df = df[df[["incident_id", "sender", "subject"]].agg(" ".join, axis=1).str.contains(text.strip(), case=False, regex=False)]
    if status:
        df = df[df["status"].isin(status)]
    if sev:
        df = df[df["severity"].isin(sev)]
    if df.empty:
        st.info("No incidents match these filters. Clear a filter to see more.")
        return
    st.caption(f"{len(df)} incidents")
    show(df[["incident_id", "severity", "score", "classification", "status", "decision", "user_action", "subject"]].rename(columns=nice), height=250)
    st.download_button("Export list as CSV", csv(df.drop(columns="record")), "incidents.csv", "text/csv")
    st.divider()
    ids = df["incident_id"].tolist()
    subj = df.set_index("incident_id")["subject"]
    iid = st.selectbox("Open incident", ids, index=ids.index("INC-2026-9001") if "INC-2026-9001" in ids else 0,
                       format_func=lambda x: f"{x}  {visible(subj[x])}", key="inc_open")
    case = db.load_incident(iid, DB)
    verdict_line(case)
    st.markdown(f"**{case['decision']}.** {case['decision_reason']}.")
    d = st.columns([1, 1, 1, 3])
    d[0].download_button("PDF report", pdf_bytes(json.dumps(case, default=str, sort_keys=True)), f"{iid}.pdf", "application/pdf", width="stretch")
    d[1].download_button("Markdown report", to_markdown(case).encode(), f"{iid}.md", "text/markdown", width="stretch")
    d[2].download_button("Case data (JSON)", json.dumps(case, default=str, indent=1, ensure_ascii=False).encode(), f"{iid}.json", "application/json", width="stretch")
    tabs = st.tabs(["Timeline", "Evidence", "Analysis", "Notes"])
    with tabs[0]:
        show(pd.DataFrame([{"Step": t["step"], "Time (UTC)": t["timestamp"][:16].replace("T", " "), "Stage": t["stage"], "Action": t["action"], "Outcome": t["outcome"],
                            "Evidence": len(t["evidence_ids"])} for t in case["timeline"]]), height=425)
        st.caption("Times are simulated from the alert time.")
    with tabs[1]:
        ev = {e["evidence_id"]: e for e in case["evidence"]}
        eid = st.selectbox("Evidence item", list(ev), format_func=lambda x: f"{x}  {ev[x]['type']}: {visible(defang(ev[x]['summary']))}", key="ev_open")
        st.text(f"Collected {ev[eid]['collected_at'][:16].replace('T', ' ')} UTC during {ev[eid]['stage'].lower()}\nSHA-256 {ev[eid]['sha256']}")
        content = ev[eid]["content"]
        if content.startswith(("{", "[")):
            content = json.dumps(json.loads(content), indent=2, ensure_ascii=False)
        st.code(visible(content), language=None, height=320, wrap_lines=True)
    with tabs[2]:
        analysis_detail(case["analysis"], iid)
    with tabs[3]:
        for n in case["notes"]:
            with st.container(border=True):
                st.caption(f"{n['created_at'][:16].replace('T', ' ')}  {visible(n['author'])}")
                st.text(visible(n["note"]))
        with st.form("note", clear_on_submit=True):
            who = st.text_input("Your name", key="note_author")
            note = st.text_area("New note", key="note_text")
            if st.form_submit_button("Add note"):
                if note.strip():
                    db.add_note(iid, who, note, DB)
                    st.rerun()
                else:
                    st.error("Write a note before adding it.")


def indicators() -> None:
    st.title("Indicators")
    df = table("""SELECT indicator, type, verdict, verification, confidence, category, source, COUNT(DISTINCT email_id) AS emails
                  FROM iocs GROUP BY indicator, type, verdict, verification, confidence, category, source ORDER BY emails DESC, indicator""")
    m = st.columns(4)
    m[0].metric("Unique indicators seen", len(df))
    m[1].metric("Malicious", int((df["verdict"] == "malicious").sum()))
    m[2].metric("Suspicious", int((df["verdict"] == "suspicious").sum()))
    m[3].metric("Unknown", int((df["verdict"] == "unknown").sum()), help="No record. This does not mean safe")
    f = st.columns([3, 2, 2])
    text = f[0].text_input("Search", placeholder="Domain, IP address, URL or hash", key="ioc_search")
    kinds = f[1].multiselect("Type", sorted(df["type"].unique()), key="ioc_type")
    ver = f[2].multiselect("Verdict", sorted(df["verdict"].unique()), key="ioc_verdict")
    if text:
        from app.modules.threat_intel import refang
        df = df[df["indicator"].str.contains(refang(text), case=False, regex=False)]
    if kinds:
        df = df[df["type"].isin(kinds)]
    if ver:
        df = df[df["verdict"].isin(ver)]
    if df.empty:
        st.info("No indicators match. Clear a filter to see more.")
        return
    show(df.assign(indicator=df["indicator"].map(defang)).rename(columns=str.capitalize), height=430)
    st.download_button("Export list as CSV", csv(df), "indicators.csv", "text/csv")


def quality() -> None:
    st.title("Detection quality")
    path = ROOT / "reports" / "performance" / "metrics.json"
    if not path.exists():
        st.warning("There are no metrics yet. Run: python scripts/build_lab.py")
        return
    m = json.loads(path.read_text(encoding="utf-8"))
    split = st.segmented_control("Data", ["holdout", "dev"], default="holdout", key="q_split",
                                 format_func={"holdout": "Holdout (not used for tuning)", "dev": "Development (used for tuning)"}.get) or "holdout"
    s = m["scoring"][f"combined/{split}"]
    v, old = s["phishing_verdict"], m["scoring_baseline"][f"combined/{split}"]["phishing_verdict"]
    c = st.columns(5)
    for col, (name, k) in zip(c, [("Precision", "precision"), ("Recall", "recall"), ("F1 score", "f1"), ("Accuracy", "accuracy")]):
        col.metric(name, f"{v[k]:.2f}", f"{v[k] - old[k]:+.2f} vs baseline")
    c[4].metric("False-positive rate", f"{v['false_positive_rate']:.1%}", f"{(v['false_positive_rate'] - old['false_positive_rate']) * 100:+.1f} pts vs baseline", delta_color="inverse")
    st.caption(f"Phishing verdict on {s['n']} emails: {v['tp']} caught, {v['fn']} missed, {v['fp']} wrongly called phishing. Synthetic data, so this is not a real-world estimate.")
    a, b = st.columns(2, gap="large")
    with a:
        st.subheader("Confusion matrix")
        plot(charts.confusion(s["confusion"], LABELS), "cm")
    with b:
        st.subheader("Benign look-alike emails")
        x = m["scoring"][f"false_positives/{split}"]["confusion"]["legitimate"]
        plot(charts.hbar(["Called phishing", "Sent for review", "Left alone"], [x["phishing"], x["suspicious"], x["legitimate"] + x["spam"]]), "fpq")
        st.caption("Genuine mail chosen because it resembles phishing.")
    st.subheader("Mistakes")
    show(pd.DataFrame([{"Email": e["record_id"], "True label": e["expected"], "Predicted": e["predicted"], "Score": e["score"], "Why it was hard": e["reasoning"]} for e in s["errors"]]))


def analyse() -> None:
    st.title("Analyse an email")
    st.write("Upload an .eml file or paste the raw message. It is processed in memory on this computer. Links are not visited and attachments are not opened.")
    up = st.file_uploader("Email file", type=["eml", "txt"], key="up")
    pasted = st.text_area("Or paste the raw message, including headers", height=180, key="paste")
    sample = ROOT / "datasets" / "emails" / "m365_scenario.eml"
    use_sample = st.toggle("Use the simulated Microsoft 365 sample", key="sample")
    raw = up.getvalue() if up else pasted.encode() if pasted.strip() else sample.read_bytes() if use_sample and sample.exists() else b""
    if not raw:
        return
    try:
        a = analyse_email(from_eml(raw))
    except Exception as exc:  # malformed input is expected here; show it instead of a stack trace
        st.error(f"This message could not be read ({type(exc).__name__}). Check that it includes the full headers.")
        return
    if not a["header"]["from_address"] and not a["header"]["received"]:
        st.error("No email headers were found. Paste the original message source, not only the visible text.")
        return
    verdict_line(a)
    analysis_detail(a, "adhoc")
    st.subheader("Indicator lookup")
    live = bool(os.getenv("VT_API_KEY"))
    st.caption("VirusTotal key found. A lookup sends the chosen indicator to VirusTotal. Files are never uploaded." if live
               else "No VirusTotal key is set, so lookups use simulated local intelligence.")
    if a["iocs"]:
        pick = st.selectbox("Indicator", [i["indicator"] for i in a["iocs"]], format_func=defang, key="vt_pick")
        if st.button("Look up", key="vt_go"):
            r = virustotal.lookup(pick)
            st.text(f"{r['label']}: {r['verdict']}\nProvider: {r['provider']}\n{r['reason']}")


with st.sidebar:
    st.markdown("### Phishing SOC Lab")
    page = st.radio("Page", PAGES, label_visibility="collapsed", key="page")
    st.caption("Synthetic data only. For training and portfolio use.")
{"Overview": overview, "Emails": emails, "Incidents": incidents, "Indicators": indicators, "Detection quality": quality, "Analyse an email": analyse}[page]()
