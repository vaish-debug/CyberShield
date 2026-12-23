import tempfile, unittest
from pathlib import Path
from streamlit.testing.v1 import AppTest
import io
from datetime import datetime
import engine, parsers, pipeline
from collectors import windows_logs

ROOT = Path(__file__).resolve().parents[1]
pipeline.DB = Path(tempfile.mkdtemp()) / "test.db"

class Tests(unittest.TestCase):
    def test_csv_to_incident(self):
        events, _ = pipeline.load_csv(ROOT / "data/sample_events.csv")
        found = pipeline.detect(pipeline.windows(events))
        self.assertTrue({"failed_logins", "outbound_mb"} <= {f["metric"] for f in found})
        self.assertGreater(pipeline.save(found, events, "CSV"), 0)
        self.assertEqual(pipeline.save(found, events, "CSV"), 0)  # deduplicated

    def test_scenarios_and_validation(self):
        start = datetime(2026, 12, 1)
        rows = [engine.aggregate(engine.events(start + engine.STEP * i), start + engine.STEP * i) for i in range(700)]
        t = start + engine.STEP * 700
        for m in engine.METRICS:
            found = pipeline.detect(rows + [engine.aggregate(engine.events(t, m), t)], 700)
            self.assertIn(m, [f["metric"] for f in found])
        quiet = pipeline.detect(rows, 604)
        self.assertLess(len(quiet), 10, "too many flags on a normal day")
        head = ",".join(pipeline.COLUMNS)
        _, bad = pipeline.load_csv(io.StringIO(head + "\nx,u,1.1.1.1,LOGIN,OK,0\n"))
        self.assertEqual(bad.reason.iat[0], "missing or invalid timestamp")
        pipeline.alert("test")
        self.assertIn("SIMULATED", pipeline.notifications().outcome.iat[0])

    def test_parsers(self):
        text = "Timestamp,Src IP,TotLen Fwd Pkts,TotLen Bwd Pkts\n14/02/2018 08:31:01,10.0.0.1,100,200\n"
        self.assertEqual(parsers.convert(io.StringIO(text), "CSE-CIC-IDS2018").bytes_transferred[0], 300)
        ns = windows_logs.NS[1:-1]
        xml = (f"<Event xmlns='{ns}'><System><EventID>4625</EventID><EventRecordID>7</EventRecordID>"
               "<TimeCreated SystemTime='2026-12-22T10:00:00Z'/><Computer>PC1</Computer></System>"
               "<EventData><Data Name='TargetUserName'>asha</Data></EventData></Event>")
        self.assertEqual(windows_logs.parse(xml)["status"], "FAILED")

    def test_every_page(self):
        at = AppTest.from_file(str(ROOT / "dashboard/app.py"), default_timeout=120).run()
        at.sidebar.button[0].click().run()
        for page in at.sidebar.radio[0].options:
            at.sidebar.radio[0].set_value(page).run()
            self.assertFalse(at.exception, page)
