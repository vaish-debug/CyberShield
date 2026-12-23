"""Turns public network-flow datasets into the CyberShield schema."""
import pandas as pd

UNSW = {0: "srcip", 7: "sbytes", 8: "dbytes", 28: "stime"}  # headerless raw files
FORMATS = {  # name: (time, source ip or None, bytes columns)
    "CICIDS2017": ("timestamp", "source ip", ["total length of fwd packets", "total length of bwd packets"]),
    "CSE-CIC-IDS2018": ("timestamp", "src ip", ["totlen fwd pkts", "totlen bwd pkts"]),
    "UNSW-NB15": ("stime", "srcip", ["sbytes", "dbytes"])}

def convert(file, name, limit=200000):
    time, ip, sizes = FORMATS[name]
    df = pd.read_csv(file, nrows=limit, low_memory=False, encoding="latin-1")
    df.columns = df.columns.str.strip().str.lower()
    if name == "UNSW-NB15" and "sbytes" not in df.columns:
        file.seek(0) if hasattr(file, "seek") else None
        df = pd.read_csv(file, header=None, nrows=limit, low_memory=False).rename(columns=UNSW)
    missing = [c for c in [time, *sizes] if c not in df.columns]
    if missing:
        raise ValueError(f"{name} needs columns: {', '.join(missing)}")
    if name == "UNSW-NB15":
        stamp = pd.to_datetime(pd.to_numeric(df[time], errors="coerce"), unit="s")
    else:
        stamp = pd.to_datetime(df[time], errors="coerce", dayfirst=True, format="mixed")
    who = df[ip].astype(str) if ip in df.columns else "unknown"
    total = sum(pd.to_numeric(df[c], errors="coerce") for c in sizes)
    return pd.DataFrame({"timestamp": stamp, "user_id": who, "source_ip": who, "event_type": "NETWORK",
                         "status": "OK", "bytes_transferred": total, "source_type": "DATASET"})
