"""Objectives 1-4 and 6: events, validation, baseline, anomalies, forecast, errors."""
import json, math, random, statistics as st, uuid
from pathlib import Path
from datetime import datetime, timedelta

STEP, SLOTS = timedelta(minutes=15), 96
# metric: (label, alert threshold per 15 min, what to do)
METRICS = {
    "failed_logins": ("Failed logins", 60, "Check the accounts and source IPs; enable MFA and lockout."),
    "suspicious_logins": ("Suspicious logins", 8, "Confirm with the user; reset the password if unknown."),
    "network_mb": ("Network traffic (MB)", 900, "Check which hosts and connections are sending the traffic."),
    "denied_files": ("Denied file access", 10, "Review the user's permissions and the files requested."),
    "outbound_mb": ("Outbound data (MB)", 300, "Check the destination; possible data leaving the company.")}
METRICS["dns_queries"] = ("DNS queries", 300, "Check the device for unusual domain lookups.")
METRICS["suspicious_processes"] = ("Suspicious processes", 3, "Check the program path, its parent and the user.")
METRICS["admin_actions"] = ("Administrator actions", 8, "Verify the administrative action with its owner.")
CONFIG = json.loads((Path(__file__).parent / "config" / "settings.json").read_text())
METRICS = {m: (v[0], CONFIG["thresholds"][m], v[2]) for m, v in METRICS.items()}
TYPES = ("login", "network", "file", "transfer", "dns", "process", "admin")
USERS = {f"user{i:02}": f"10.0.0.{i}" for i in range(1, 21)}

def events(ts, attack=None):
    """Synthetic events for one 15-minute window. `attack` is a metric name."""
    day = 0.2 + math.exp(-(((ts.hour + ts.minute / 60) - 12) / 4) ** 2)
    out = []
    def add(kind, status, value=1, n=1, user=None, ip=None, path=""):
        for _ in range(n):
            u = user or random.choice(list(USERS))
            out.append({"id": uuid.uuid4().hex, "ts": ts.isoformat(), "user": u,
                        "ip": ip or USERS[u], "type": kind, "status": status, "value": value, "path": path})
    def about(x):
        x *= CONFIG["event_rate"]
        return max(0, round(random.gauss(x, math.sqrt(x))))
    add("login", "success", n=about(15 * day))
    add("login", "failed", n=about(10 * day + 1))
    if random.random() < 0.3:
        add("login", "success", ip="203.0.113.9")
    add("network", "ok", max(0, round(random.gauss(100 * day, 8), 1)), 4)
    add("file", "denied", n=about(1.5 * day))
    add("transfer", "ok", max(0, round(random.gauss(25 * day, 3), 1)), 3)
    add("dns", "ok", n=about(40 * day))
    add("process", "ok", n=about(4 * day), path=r"C:\Program Files\Office\winword.exe")
    add("admin", "ok", n=about(0.5 * day))
    add("file", "download", n=about(3 * day))
    if attack == "failed_logins":
        add("login", "locked", user="user02", ip="198.51.100.7")
        add("login", "failed", n=150, user="user02", ip="198.51.100.7")
    elif attack == "suspicious_logins":
        add("login", "success", n=20, ip="198.51.100.7")
    elif attack == "network_mb":
        add("network", "ok", 500, 4)
    elif attack == "denied_files":
        add("file", "denied", n=30, user="user07")
    elif attack == "dns_queries":
        add("dns", "ok", n=500, user="user05")
    elif attack == "suspicious_processes":
        add("process", "ok", n=6, user="user13", path=r"C:\Users\user13\AppData\Local\Temp\powershell.exe")
    elif attack == "admin_actions":
        add("admin", "ok", n=20, user="user09")
    elif attack == "outbound_mb":
        add("transfer", "ok", 300, 3, user="user11")
    return out

def validate(e, seen):
    try:
        datetime.fromisoformat(e["ts"])
        value = float(e["value"])
        if e["type"] not in TYPES or not e["user"]:
            return "missing or unknown field"
    except (KeyError, TypeError, ValueError):
        return "missing or bad value"
    if not math.isfinite(value) or value < 0:
        return "out of range"
    if e["id"] in seen:
        return "duplicate"
    seen.add(e["id"])
    return None

def suspicious(e):
    night = datetime.fromisoformat(e["ts"]).hour < 5
    return (e["type"] == "login" and e["status"] == "success"
            and (night or e["ip"] != USERS.get(e["user"])))

def odd_path(e):
    """A program started from a temporary or profile folder. Not proof of malware."""
    path = str(e.get("path", "")).lower()
    return e["type"] == "process" and ("\\temp\\" in path or "\\appdata\\" in path)

def aggregate(batch, ts):
    row = {"ts": ts.isoformat(), **{m: 0 for m in METRICS}}
    row.update(suspicious_processes=sum(odd_path(e) for e in batch),
               admin_actions=sum(e["type"] == "admin" for e in batch))
    row.update(dns_queries=sum(e["type"] == "dns" for e in batch),
               auth_events=sum(e["type"] == "login" for e in batch),
               success_logins=sum(e["type"] == "login" and e["status"] == "success" for e in batch),
               file_events=sum(e["type"] == "file" for e in batch))
    for e in batch:
        v = float(e["value"])
        if e["type"] == "login" and e["status"] == "failed":
            row["failed_logins"] += 1
        if suspicious(e):
            row["suspicious_logins"] += 1
        if e["type"] == "network":
            row["network_mb"] += v
        if e["type"] == "file" and e["status"] == "denied":
            row["denied_files"] += 1
        if e["type"] == "transfer":
            row["outbound_mb"] += v
    return {k: round(v, 1) if k != "ts" else v for k, v in row.items()}

def same_time(past, m, ts):
    key = ts[11:16]
    return [r[m] for r in past[-14 * SLOTS:] if r["ts"][11:16] == key]

def anomaly(past, row, m):
    """Returns an incident if the window is far above normal for this time of day."""
    same = same_time(past, m, row["ts"])
    if len(same) < 5:
        return None
    usual, value = st.median(same), row[m]
    if value <= usual + max(METRICS[m][1] * 0.2, 4 * st.pstdev(same)):
        return None
    ratio = value / max(usual, 1)
    level = "Critical" if ratio >= 5 else "High" if ratio >= 3 else "Medium" if ratio >= 2 else "Low"
    return {"ts": row["ts"], "metric": m, "severity": level, "value": value,
            "usual": round(usual, 1), "ratio": round(ratio, 1)}

def forecast(rows, m, steps=4):
    """Median of the same time over 7 days, scaled by the recent level."""
    def usual(i):
        vals = [rows[j][m] for d in range(1, 8)
                if 0 <= (j := len(rows) + i - d * SLOTS) < len(rows)]
        return st.median(vals) if vals else rows[-1][m]
    ratio = (sum(r[m] for r in rows[-4:]) + 1) / (sum(usual(i) for i in range(-4, 0)) + 1)
    ratio = min(3, max(0.5, ratio))
    return [round(usual(i) * (1 + (ratio - 1) * 0.6 ** (i + 1)), 1) for i in range(steps)]

def profile(rows, m):
    values = [r[m] for r in rows]
    hours = [[r[m] for r in rows if int(r["ts"][11:13]) == h] for h in range(24)]
    avg = st.mean(values)
    return {"baseline": round(st.median(values), 1), "average": round(avg, 1),
            "peak": max(values), "peak_to_average": round(max(values) / max(avg, 1), 2),
            "hourly": [round(st.mean(h), 1) if h else 0 for h in hours]}

def off_hours_high(rows, m):
    """Last 5 night windows stay well above the usual night level."""
    night = [r[m] for r in rows if int(r["ts"][11:13]) < 5]
    return len(night) > 40 and st.mean(night[-5:]) > 1.5 * st.median(night) + 1

def evaluate(rows, m, windows=SLOTS):
    pairs = [(rows[i][m], forecast(rows[:i], m, 1)[0], rows[i - SLOTS][m])
             for i in range(len(rows) - windows, len(rows))]
    def score(k):
        return {"MAE": round(st.mean(abs(p[0] - p[k]) for p in pairs), 2),
                "RMSE": round(math.sqrt(st.mean((p[0] - p[k]) ** 2 for p in pairs)), 2),
                "MAPE": round(100 * st.mean(abs(p[0] - p[k]) / max(p[0], 1) for p in pairs), 1)}
    return {"model": score(1), "yesterday": score(2)}
