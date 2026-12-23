"""Run as Administrator on your own PC or lab VM:  python collectors/windows_logs.py
Writes data/windows_events.csv, ready for the Upload CSV page."""
import csv, subprocess, sys, xml.etree.ElementTree as ET
from pathlib import Path

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
KINDS = {"4624": ("LOGIN", "SUCCESS"), "4625": ("LOGIN", "FAILED"), "4740": ("LOGIN", "LOCKED"),
         "4688": ("PROCESS", "OK"), "4672": ("ADMIN", "OK")}
FIELDS = ["event_id", "timestamp", "user_id", "source_ip", "event_type", "status",
          "bytes_transferred", "device_id", "source_type", "process_name"]

def parse(xml):
    root = ET.fromstring(xml)
    system = root.find(NS + "System")
    code = system.findtext(NS + "EventID")
    data = {d.get("Name"): d.text for d in root.iter(NS + "Data")}
    if code not in KINDS or (code == "4624" and data.get("LogonType") not in ("2", "3", "7", "10")):
        return None
    kind, status = KINDS[code]
    return dict(zip(FIELDS, [
        "WIN" + system.findtext(NS + "EventRecordID"), system.find(NS + "TimeCreated").get("SystemTime"),
        data.get("TargetUserName") or data.get("SubjectUserName"), data.get("IpAddress") or "-",
        kind, status, 0, system.findtext(NS + "Computer"), "WINDOWS", data.get("NewProcessName") or ""]))

if __name__ == "__main__":
    cmd = ("Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,4740,4688,4672} "
           "-MaxEvents 5000 | ForEach-Object { $_.ToXml() }")
    out = subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True)
    if out.returncode:
        sys.exit("Could not read the Security log. Run as Administrator.\n" + out.stderr[:500])
    rows = [parse(x + "</Event>") for x in out.stdout.split("</Event>") if "<Event" in x]
    path = Path(__file__).resolve().parents[1] / "data" / "windows_events.csv"
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, FIELDS)
        w.writeheader()
        w.writerows(r for r in rows if r)
    print(f"Saved {sum(map(bool, rows))} events to {path}")
