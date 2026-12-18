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

if __name__ == "__main__": unittest.main()
