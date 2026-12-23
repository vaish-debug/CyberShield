import io, json, sys
from datetime import datetime
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dotenv import load_dotenv
load_dotenv(ROOT / ".env")
import pandas as pd, plotly.graph_objects as go, streamlit as st
import cloud, engine, parsers, pipeline

st.set_page_config(page_title="CyberShield", layout="wide")
ss = st.session_state
M = list(engine.METRICS)
LABEL = {m: v[0] for m, v in engine.METRICS.items()}

def as_frame(batch):
    df = pd.DataFrame(batch)
    df["ts"] = pd.to_datetime(df.ts)
    return df

if "rows" not in ss:
    now = datetime.now().replace(minute=0, second=0, microsecond=0)
    ss.rows, batch = [], []
    for i in range(7 * 96, 0, -1):
        t = now - engine.STEP * i
        batch = engine.events(t)
        ss.rows.append(engine.aggregate(batch, t))
    ss.events, ss.attack, ss.ticks = as_frame(batch), None, 0

def tick():
    t = datetime.fromisoformat(ss.rows[-1]["ts"]) + engine.STEP
    batch = as_frame(engine.events(t, ss.attack))
    ss.attack = None
    ss.rows.append(engine.aggregate(batch.assign(ts=t.isoformat()).to_dict("records"), t))
    ss.events = pd.concat([batch, ss.events]).head(500)
    pipeline.save(pipeline.detect(ss.rows[-700:], len(ss.rows[-700:]) - 1) + pipeline.repeated(batch), batch, "SYNTHETIC")
    ss.ticks += 1
    if ss.ticks % 10 == 0:
        pipeline.safe(cloud.put_file, f"raw/{t:%Y%m%dT%H%M}.csv", ss.events.to_csv(index=False))
        pipeline.safe(cloud.put_item, "summary", t.isoformat(), ss.rows[-1])

st.sidebar.title("CyberShield")
st.sidebar.caption("AWS mode" if cloud.ON else "Local simulation mode")
page = st.sidebar.radio("Page", ["Overview", "Live events", "Anomalies", "Forecast",
                                 "Incidents", "Upload CSV", "Reports"])
running = st.sidebar.toggle("Run live simulation")
kind = st.sidebar.selectbox("Scenario", M, format_func=LABEL.get)
if st.sidebar.button("Simulate scenario"):
    ss.attack = kind
    tick()

@st.fragment(run_every=engine.CONFIG["refresh_seconds"] if running else None)
def view():
    if running:
        tick()
    inc = pipeline.incidents()
    st.header(page)
    if page == "Overview":
        a, b, c = st.columns(3)
        a.metric("Events in latest view", len(ss.events))
        b.metric("Open incidents", int((inc.status != "Resolved").sum()))
        c.metric("High or critical, open", int((inc.severity.isin(["High", "Critical"]) & (inc.status != "Resolved")).sum()))
        m = st.selectbox("Activity", M, format_func=LABEL.get)
        st.line_chart(pd.DataFrame(ss.rows[-96:]).set_index("ts")[m])
        st.dataframe(inc.head(5)[["ts", "severity", "reason", "status"]], hide_index=True)
    elif page == "Live events":
        types = st.multiselect("Event type", engine.TYPES)
        users = st.multiselect("User", sorted(ss.events.user.unique()))
        e = ss.events
        e = e[e.type.isin(types)] if types else e
        e = e[e.user.isin(users)] if users else e
        st.dataframe(e[["ts", "user", "ip", "type", "status", "value"]], hide_index=True)
    elif page == "Anomalies":
        st.caption("Unusual activity needing investigation. Not proof of an attack.")
        sev = st.multiselect("Severity", ["Medium", "High", "Critical"])
        show = inc[inc.severity.isin(sev)] if sev else inc
        st.dataframe(show[["ts", "source", "severity", "value", "baseline", "method", "users", "ips", "reason"]], hide_index=True)
    elif page == "Forecast":
        extra = {"auth_events": "Authentication events", "success_logins": "Successful logins", "file_events": "File activity"}
        names = {**LABEL, **extra}
        m = st.selectbox("Activity", list(names), format_func=names.get)
        limit = engine.METRICS[m][1] if m in M else None
        y = [r[m] for r in ss.rows[-672:]]
        f = pipeline.forecast(y)
        x = [r["ts"] for r in ss.rows[-672:]]
        ahead = [pd.Timestamp(x[-1]) + pd.Timedelta(minutes=15 * i) for i in range(1, 5)]
        fig = go.Figure([go.Scatter(x=x[-96:], y=y[-96:], name="Actual"),
                         go.Scatter(x=x[-96:], y=f["predicted"][-96:], name="Predicted"),
                         go.Scatter(x=ahead, y=f["ahead"], name="Next hour")])
        if limit:
            fig.add_hline(y=limit, line_color="red", annotation_text="Threshold")
        st.plotly_chart(fig)
        st.write(f"Model chosen on validation data: **{f['best']}**. Errors below are on later test data.")
        st.dataframe(f["scores"], hide_index=True)
        if limit and max(f["ahead"]) >= 0.9 * limit:
            st.warning("Forecast is near the threshold.")
            key = f"{m}-{x[-1][:13]}"
            if ss.get("warned") != key:
                ss.warned = key
                pipeline.alert(f"Forecast near threshold: {LABEL[m]} {max(f['ahead'])}")
    elif page == "Incidents":
        if inc.empty:
            st.info("No incidents yet. Use Simulate scenario in the sidebar.")
            return
        a, b, c = st.columns(3)
        sev = a.multiselect("Severity", ["Medium", "High", "Critical"], key="fs")
        cat = b.multiselect("Category", M, format_func=LABEL.get, key="fc")
        day = c.date_input("On date", value=None, key="fd")
        inc = inc[inc.severity.isin(sev)] if sev else inc
        inc = inc[inc.metric.isin(cat)] if cat else inc
        inc = inc[inc.ts.str.startswith(str(day))] if day else inc
        if inc.empty:
            st.info("No incidents match these filters.")
            return
        st.dataframe(inc[["ts", "source", "severity", "metric", "status"]], hide_index=True)
        i = st.selectbox("Incident", inc.id)
        r = inc[inc.id == i].iloc[0]
        st.json(r.to_dict())
        ids = r.evidence.split(", ")
        key = "id" if "id" in ss.events else "event_id"
        proof = ss.events[ss.events[key].isin(ids)]
        if len(proof):
            st.caption("Supporting events still in memory")
            st.dataframe(proof[["ts", "user", "ip", "type", "status", "value", "path"]], hide_index=True)
        states = ["New", "Investigating", "Resolved"]
        status = st.selectbox("Status", states, states.index(r.status), key="s" + i)
        notes = st.text_area("Investigation notes", r.notes, key="n" + i)
        if r.status == "New" and st.button("Acknowledge"):
            pipeline.update(i, "Investigating", notes)
            st.rerun()
        if st.button("Save incident"):
            pipeline.update(i, status, notes)
            st.rerun()

    elif page == "Reports":
        st.subheader("Notifications")
        st.dataframe(pipeline.notifications(), hide_index=True)
        st.subheader("Recommendations")
        for m in inc.metric.unique():
            st.write("- " + engine.METRICS[m][2])
        if st.button("Test detection on labelled synthetic data"):
            rows, truth = list(ss.rows[:672]), {}
            for i, m in enumerate(M):
                t = datetime.fromisoformat(rows[-1]["ts"]) + engine.STEP * (i * 8 + 1)
                truth[t.isoformat()] = m
            for k in range(1, 41):
                t = datetime.fromisoformat(ss.rows[671]["ts"]) + engine.STEP * k
                rows.append(engine.aggregate(engine.events(t, truth.get(t.isoformat())), t))
            hits = {(f["ts"], f["metric"]) for f in pipeline.detect(rows, 672)}
            found = len(hits & set(truth.items()))
            p, r = found / max(len(hits), 1), found / len(truth)
            st.write(f"Synthetic test: detected {found} of {len(truth)} scenarios; {len(hits) - found} other flags. "
                     f"Precision {p:.2f}, recall {r:.2f}, F1 {2 * p * r / max(p + r, 1e-9):.2f}.")
        day = inc[inc.ts >= (pd.Timestamp.now() - pd.Timedelta("1D")).isoformat()]
        report = json.dumps({"generated": str(datetime.now()), "incidents_last_day": day.to_dict("records")}, indent=2)
        st.download_button("Download daily report", report, "report.json")
        st.download_button("Download all incidents", inc.to_csv(index=False), "incidents.csv")
        if cloud.ON and st.button("Save report to S3"):
            pipeline.safe(cloud.put_file, "reports/latest.json", report)

if page == "Upload CSV":
    st.header(page)
    mode = st.selectbox("Analysis mode", ["CyberShield / Windows CSV", *parsers.FORMATS])
    file = st.file_uploader("Security events CSV", type="csv")
    st.caption("Columns: " + ", ".join(pipeline.COLUMNS) + " (event_id and device_id optional)")
    if file:
        try:
            data = file
            if mode in parsers.FORMATS:
                data = io.StringIO(parsers.convert(file, mode).to_csv(index=False))
            events, rejected = pipeline.load_csv(data)
            st.write(f"{len(events)} valid, {len(rejected)} rejected rows")
            if len(rejected):
                st.dataframe(rejected.head(50), hide_index=True)
                st.download_button("Download validation report", rejected.to_csv(index=False), "rejected.csv")
            can = pipeline.available(events)
            st.info("Unavailable for this file: " + (", ".join(LABEL[m] for m in M if m not in can) or "none"))
            st.dataframe(events.head(20), hide_index=True)
            if st.button("Run analysis", disabled=events.empty):
                rows = pipeline.windows(events)
                found = [f for f in pipeline.detect(rows) if f["metric"] in can] + pipeline.repeated(events)
                source = str(events.source_type.iloc[0]) if "source_type" in events else "CSV"
                new = pipeline.save([dict(f) for f in found], events, source)
                st.success(f"{len(rows)} windows, {len(found)} detections, {new} new incidents")
                if found:
                    st.dataframe(found, hide_index=True)
                summary = pd.DataFrame(rows)
                st.line_chart(summary.set_index("ts"))
                st.download_button("Download analysis", summary.to_csv(index=False), "analysis.csv")
                pipeline.safe(cloud.put_file, f"processed/{file.name}", summary.to_csv(index=False))
        except (ValueError, pd.errors.ParserError) as e:
            st.error(str(e))
else:
    view()
