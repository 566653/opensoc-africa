import json, os, tempfile, unittest
from opensoc_africa.core import analyze_events, load_jsonl

class CoreTests(unittest.TestCase):
    def test_repeated_failures(self):
        report = analyze_events([{"event_id":4625,"source_ip":"192.0.2.1"} for _ in range(5)])
        self.assertEqual(report["findings"][0]["rule_id"], "AUTH-REPEATED-FAILURE")
    def test_audit_clear(self):
        self.assertEqual(analyze_events([{"event_id":1102}])["findings"][0]["severity"], "high")
    def test_below_threshold(self):
        self.assertEqual(analyze_events([{"event_id":4625} for _ in range(4)])["findings_count"], 0)
    def test_threshold_validation(self):
        with self.assertRaises(ValueError): analyze_events([], 1)
    def test_jsonl(self):
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as f:
            f.write(json.dumps({"event_id":4720}) + "\n"); path=f.name
        try: self.assertEqual(load_jsonl(path)[0]["event_id"], 4720)
        finally: os.unlink(path)
    def test_linux_ssh_auth_fixture(self):
        path = os.path.join(os.path.dirname(__file__), "..", "data", "linux-ssh-auth.jsonl")
        events = load_jsonl(path)
        self.assertGreaterEqual(len(events), 2)
        outcomes = {e.get("outcome") for e in events}
        self.assertIn("success", outcomes)
        self.assertIn("failure", outcomes)
        # Fixture is synthetic Linux SSH auth data; confirm expected fields are present.
        for event in events:
            for field in ("timestamp", "event_id", "source", "host", "username", "source_ip", "outcome", "auth_method", "message"):
                self.assertIn(field, event)

if __name__ == "__main__": unittest.main()
