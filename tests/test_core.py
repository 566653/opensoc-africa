import json
import os
import tempfile
import unittest
from pathlib import Path

from opensoc_africa.core import SSH_AUTH_FAILURE, SSH_AUTH_SUCCESS, analyze_events, load_jsonl


class CoreTests(unittest.TestCase):
    def test_repeated_failures(self):
        report = analyze_events([{"event_id": 4625, "source_ip": "192.0.2.1"} for _ in range(5)])
        self.assertEqual(report["findings"][0]["rule_id"], "AUTH-REPEATED-FAILURE")

    def test_repeated_ssh_failures(self):
        report = analyze_events([{"event_id": SSH_AUTH_FAILURE, "source_ip": "198.51.100.4"} for _ in range(5)])
        self.assertEqual(report["findings"][0]["rule_id"], "SSH-AUTH-REPEATED-FAILURE")

    def test_ssh_successes_do_not_trigger_failure_finding(self):
        report = analyze_events([{"event_id": SSH_AUTH_SUCCESS, "source_ip": "192.0.2.4"} for _ in range(5)])
        self.assertEqual(report["findings_count"], 0)

    def test_ssh_fixture_loads_with_both_outcomes(self):
        fixture = Path(__file__).resolve().parents[1] / "data" / "linux-ssh-auth.jsonl"
        events = load_jsonl(str(fixture))
        self.assertTrue(any(event["event_id"] == SSH_AUTH_SUCCESS for event in events))
        self.assertTrue(any(event["event_id"] == SSH_AUTH_FAILURE for event in events))
        self.assertTrue(all(isinstance(event["event_id"], int) for event in events))

    def test_audit_clear(self):
        self.assertEqual(analyze_events([{"event_id": 1102}])["findings"][0]["severity"], "high")

    def test_below_threshold(self):
        self.assertEqual(analyze_events([{"event_id": 4625} for _ in range(4)])["findings_count"], 0)

    def test_threshold_validation(self):
        with self.assertRaises(ValueError):
            analyze_events([], 1)

    def test_jsonl(self):
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as f:
            f.write(json.dumps({"event_id": 4720}) + "\n")
            path = f.name
        try:
            self.assertEqual(load_jsonl(path)[0]["event_id"], 4720)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
