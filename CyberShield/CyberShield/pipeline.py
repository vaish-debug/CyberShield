"""CSV ingestion, time windows, detection, incidents and forecasting."""
import json, sqlite3, warnings
from datetime import datetime
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from statsmodels.tsa.arima.model import ARIMA
import cloud, engine

DB = Path(__file__).parent / "data" / "cybershield.db"
COLUMNS = ["timestamp", "user_id", "source_ip", "event_type", "status", "bytes_transferred"]
M = list(engine.METRICS)

def load_csv(file):
    """Returns (clean events, rejected rows with the reason for each)."""
    df = pd.read_csv(file)
    df.columns = df.columns.str.strip().str.lower()
    missing = [c for c in COLUMNS if c not in df.columns]
    if missing:
        raise ValueError("Missing columns: " + ", ".join(missing))
    if "event_id" not in df:
        dup = df.duplicated()
        df["event_id"] = [f"ROW{i + 2}" for i in range(len(df))]
    else:
        dup = df.duplicated("event_id")
    df["ts"] = pd.to_datetime(df.timestamp, errors="coerce", utc=True, format="mixed").dt.tz_localize(None)
    size = pd.to_numeric(df.bytes_transferred, errors="coerce")
    df["type"] = df.event_type.astype(str).str.lower()
    df["status"] = df.status.astype(str).str.lower()
    reason = pd.Series("", index=df.index)
    for bad, text in ((dup, "duplicate"), (df.ts.isna(), "missing or invalid timestamp"),
                      (df.user_id.isna(), "missing user"), (~(size >= 0), "missing or negative bytes"),
                      (~df.type.isin(engine.TYPES), "unknown event type")):
        reason = reason.mask(bad & (reason == ""), text)
    rejected = df[reason != ""].drop(columns=["ts", "type"]).assign(reason=reason)
    df = df[reason == ""].assign(bytes_transferred=size).rename(columns={"user_id": "user", "source_ip": "ip"})
    if "process_name" in df:
        df["path"] = df.process_name.fillna("")
    df["value"] = np.where(df.type.isin(["network", "transfer"]), df.bytes_transferred / 1e6, 1)
    return df.sort_values("ts"), rejected

def flag(events, synthetic=False):
    """Adds one column per metric: how much each event contributes to it."""
    e = events.copy()
    if synthetic:
        known = pd.Series(engine.USERS)
    else:
        known = e.groupby("user").ip.agg(lambda s: s.mode().iat[0] if len(s.mode()) else None)
    login, ok = e.type == "login", e.status == "success"
    path = e.path.astype(str) if "path" in e else pd.Series("", index=e.index)
    e["failed_logins"] = (login & (e.status == "failed")).astype(int)
    e["suspicious_logins"] = (login & ok & ((e.ts.dt.hour < 5) | (e.ip != e.user.map(known)))).astype(int)
    e["network_mb"] = e.value.where(e.type == "network", 0)
    e["denied_files"] = ((e.type == "file") & (e.status == "denied")).astype(int)
    e["outbound_mb"] = e.value.where(e.type == "transfer", 0)
    e["dns_queries"] = (e.type == "dns").astype(int)
    e["suspicious_processes"] = ((e.type == "process") & path.str.lower().str.contains(r"\\(?:temp|appdata)\\")).astype(int)
    e["admin_actions"] = (e.type == "admin").astype(int)
    e["auth_events"] = login.astype(int)
    e["success_logins"] = (login & ok).astype(int)
    e["file_events"] = (e.type == "file").astype(int)
    return e

def windows(events):
    """15-minute metric counts for uploaded data."""
    cols = M + ["auth_events", "success_logins", "file_events"]
    w = flag(events).set_index("ts")[cols].resample("15min").sum()
    return [{"ts": t.isoformat(), **r} for t, r in w.to_dict("index").items()]

def available(events):
    """Detections this data can support."""
    need = {"failed_logins": "login", "suspicious_logins": "login", "network_mb": "network",
            "denied_files": "file", "outbound_mb": "transfer", "dns_queries": "dns",
            "suspicious_processes": "process", "admin_actions": "admin"}
    has_path = "path" in events and events.path.astype(str).str.len().gt(0).any()
    return [m for m in M if need[m] in set(events.type) and (m != "suspicious_processes" or has_path)]

def detect(rows, start=8):
    """Rule, z-score and Isolation Forest checks for windows from `start` on."""
    X = np.array([[r[m] for m in M] for r in rows])
    if len(rows) <= start:
        return []
    forest = IsolationForest(contamination=0.02, random_state=1).fit(X[:max(start, int(len(X) * .7))])
    odd = forest.predict(X) == -1
    found = []
    for i in range(start, len(rows)):
        for j, m in enumerate(M):
            label, limit, action = engine.METRICS[m]
            same = engine.same_time(rows[:i], m, rows[i]["ts"])
            past = np.array(same if len(same) >= 5 else X[:i, j])
            value, usual = X[i, j], float(np.median(past))
            z = (value - past.mean()) / max(past.std(), 1)
            rule, stat = value >= limit, z > 4 and value > max(3, .2 * limit)
            if not (rule or stat):
                continue
            ratio = value / max(usual, 1)
            level = "Critical" if ratio >= 5 else "High" if ratio >= 3 or rule else "Medium"
            methods = [n for n, hit in (("rule", rule), ("z-score", stat), ("isolation forest", odd[i])) if hit]
            found.append({"ts": rows[i]["ts"], "metric": m, "value": round(float(value), 1),
                          "baseline": round(usual, 1), "severity": level, "method": ", ".join(methods),
                          "reason": f"{label} {value:.0f} against usual {usual:.0f}. {action}"})
    return found

def repeated(events):
    """Many failed logins from one source IP inside a 15-minute window."""
    bad = events[(events.type == "login") & (events.status == "failed")]
    limit = engine.CONFIG["failures_per_source"]
    counts = bad.groupby([bad.ts.dt.floor("15min"), "ip"]).size()
    return [{"ts": t.isoformat(), "metric": "failed_logins", "value": int(n), "baseline": 0,
             "severity": "High", "method": "rule (per source)", "who": ip,
             "reason": f"{n} failed logins from {ip}. Check this source and the accounts tried."}
            for (t, ip), n in counts.items() if n >= limit]

def db():
    DB.parent.mkdir(exist_ok=True)
    c = sqlite3.connect(DB)
    c.execute("""CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, ts TEXT, source TEXT,
      metric TEXT, severity TEXT, value REAL, baseline REAL, method TEXT, reason TEXT,
      users TEXT, ips TEXT, devices TEXT, status TEXT DEFAULT 'New', notes TEXT DEFAULT '')""")
    if "evidence" not in [r[1] for r in c.execute("PRAGMA table_info(incidents)")]:
        c.execute("ALTER TABLE incidents ADD COLUMN evidence TEXT DEFAULT ''")
    c.execute("CREATE TABLE IF NOT EXISTS notifications(ts TEXT, message TEXT, outcome TEXT)")
    return c

def alert(message):
    """Send through SNS in AWS mode, otherwise record a simulated notification."""
    outcome = "SIMULATED (not sent)"
    if cloud.ON:
        try:
            cloud.notify(message)
            outcome = "sent to SNS"
        except Exception as e:
            outcome = f"FAILED: {e}"
            print("SNS failed:", e)
    with db() as c:
        c.execute("INSERT INTO notifications VALUES(datetime('now','localtime'),?,?)", (message, outcome))

def notifications():
    with db() as c:
        return pd.read_sql("SELECT * FROM notifications ORDER BY rowid DESC LIMIT 50", c)

def safe(fn, *a):
    try:
        fn(*a)
    except Exception as e:
        print("AWS failed:", e)

def save(found, events, source):
    """Store new incidents, one per activity per hour, and alert on live ones."""
    new = 0
    for f in found:
        start = pd.Timestamp(f["ts"])
        e = events[(events.ts >= start) & (events.ts < start + pd.Timedelta("15min"))]
        flagged = flag(e, source == "SYNTHETIC") if len(e) else e
        e = e[flagged[f["metric"]] > 0] if len(e) else e
        top = lambda col: ", ".join(e[col].dropna().astype(str).value_counts().index[:3]) if col in e else ""
        who = f.pop("who", "")
        if who:
            e = e[e.ip == who]
        row = {**f, "id": f"{source}-{f['metric']}-{f['ts'][:13]}-{who}", "source": source,
               "users": top("user"), "ips": top("ip"), "devices": top("device_id"),
               "evidence": ", ".join(e["id" if "id" in e else "event_id"].astype(str).head(20))}
        with db() as c:
            added = c.execute(f"INSERT OR IGNORE INTO incidents({','.join(row)}) VALUES({','.join('?' * len(row))})",
                              list(row.values())).rowcount
        if added:
            new += 1
            safe(cloud.put_item, "incident", row["id"], row)
            if source == "SYNTHETIC" and row["severity"] != "Medium":
                alert(f"{row['severity']}: {row['reason']} Please investigate.")
    return new

def incidents():
    with db() as c:
        return pd.read_sql("SELECT * FROM incidents ORDER BY ts DESC", c)

def update(incident_id, status, notes):
    with db() as c:
        c.execute("UPDATE incidents SET status=?, notes=? WHERE id=?", (status, notes, incident_id))
    safe(cloud.put_item, "status", incident_id, {"status": status, "notes": notes})

def forecast(values, steps=4):
    """Pick a model on validation data, report error on later test data."""
    y = np.array(values, float)
    if len(y) < 60:
        raise ValueError("Forecasting needs at least 60 windows (15 hours).")
    a, b = int(len(y) * .7), int(len(y) * .85)
    s = pd.Series(y)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        fit = ARIMA(y[:a], order=(2, 0, 1)).fit()
        preds = {"Moving average": s.rolling(4).mean().shift(1).to_numpy(),
                 "Exponential smoothing": s.ewm(alpha=.4).mean().shift(1).to_numpy(),
                 "ARIMA": fit.apply(y).predict()}
        if a > 96:
            preds["Same time yesterday"] = s.shift(96).to_numpy()
        best = min(preds, key=lambda k: np.nanmean(abs(y[a:b] - preds[k][a:b])))
        if best == "ARIMA":
            ahead = fit.apply(y).forecast(steps)
        elif best == "Same time yesterday":
            ahead = y[-96:][:steps]
        else:
            last = y[-4:].mean() if best == "Moving average" else s.ewm(alpha=.4).mean().iat[-1]
            ahead = [last] * steps
    percent = lambda p: round(float(np.mean(abs(y[b:] - p[b:]) / y[b:]) * 100), 1) if y[b:].min() >= 5 else "n/a"
    table = [{"MAPE %": percent(p), "model": k, "MAE": round(float(np.mean(abs(y[b:] - p[b:]))), 2),
              "RMSE": round(float(np.sqrt(np.mean((y[b:] - p[b:]) ** 2))), 2)} for k, p in preds.items()]
    return {"best": best, "scores": table, "test_start": b, "predicted": preds[best],
            "ahead": [max(0, round(float(v), 1)) for v in ahead]}
