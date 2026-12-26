"""Check both the detection rules and the command-line interface."""

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from triage import Event, load_events, triage


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "samples" / "auth_events.csv"


def event(minute, outcome="failure", user="demo_user", ip="192.0.2.1"):
    return Event(datetime(2027, 1, 1, 9, minute, tzinfo=timezone.utc), user, ip, outcome)


class RulesTests(unittest.TestCase):
    def test_example_finds_two_rules(self):
        findings = triage(load_events(SAMPLE))
        self.assertEqual([f.rule for f in findings], ["REPEATED_FAILURES", "SUCCESS_AFTER_FAILURES"])
        self.assertEqual([f.failures for f in findings], [3, 3])

    def test_clears_history_on_success(self):
        findings = triage([event(0), event(1), event(2, "success"), event(3), event(4)])
        self.assertEqual(findings, [])

    def test_success_after_expired_failure_window(self):
        findings = triage([event(0), event(1), event(2), event(9, "success")])
        self.assertEqual([f.rule for f in findings], ["REPEATED_FAILURES"])

    def test_threshold_crossing_not_repeated_at_every_failure(self):
        findings = triage([event(0), event(1), event(2), event(3), event(4)])
        self.assertEqual(len(findings), 1)

    def test_inclusive_window_boundary(self):
        findings = triage([event(0), event(2), event(5)])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].failures, 3)

    def test_user_and_ip_are_independent(self):
        findings = triage([
            event(0), event(1, user="someone_else"), event(2, ip="192.0.2.2"),
            event(3, user="someone_else", ip="192.0.2.2"),
        ])
        self.assertEqual(findings, [])

    def test_out_of_order_input(self):
        findings = triage([event(3, "success"), event(2), event(0), event(1)])
        self.assertEqual([f.rule for f in findings], ["REPEATED_FAILURES", "SUCCESS_AFTER_FAILURES"])

    def test_custom_threshold_window(self):
        findings = triage([event(0), event(2)], threshold=2, window_minutes=2)
        self.assertEqual(len(findings), 1)

    def test_equal_timestamp_uses_input_order(self):
        findings = triage([event(0), event(0), event(0), event(0, "success")])
        self.assertEqual(len(findings), 2)

    def test_threshold_validation(self):
        with self.assertRaises(ValueError):
            triage([], threshold=0)


class ParsingAndCLITests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "triage.py"), *map(str, args)],
            text=True, capture_output=True, check=False,
        )

    def test_timezone_and_ipv6(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.csv"
            path.write_text(
                "timestamp,user,source_ip,outcome\n2027-01-01T14:00:00+05:00,demo,2001:db8::1,FAILURE\n",
                encoding="utf-8",
            )
            event_ = load_events(path)[0]
            self.assertEqual(event_.timestamp.hour, 9)
            self.assertEqual(event_.source_ip, "2001:db8::1")

    def test_invalid_input_has_line_number_and_nonzero_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.csv"
            path.write_text("timestamp,user,source_ip,outcome\n2027-01-01T09:00:00,demo,192.0.2.1,failure\n")
            result = self.run_cli(path)
            self.assertEqual(result.returncode, 2)
            self.assertIn("CSV line 2", result.stderr)

    def test_json_output(self):
        result = self.run_cli(SAMPLE, "--json")
        self.assertEqual(result.returncode, 0)
        parsed = json.loads(result.stdout)
        self.assertEqual(parsed["events_reviewed"], 8)
        self.assertEqual(len(parsed["findings"]), 2)

    def test_text_output(self):
        result = self.run_cli(SAMPLE)
        self.assertEqual(result.returncode, 0)
        self.assertIn("Reviewed 8 events; 2 findings.", result.stdout)
        self.assertIn("SUCCESS_AFTER_FAILURES", result.stdout)

    def test_invalid_option(self):
        result = self.run_cli(SAMPLE, "--window", "0")
        self.assertEqual(result.returncode, 2)
        self.assertIn("positive integer", result.stderr)

    def test_missing_file(self):
        result = self.run_cli(ROOT / "not-a-real-file.csv")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Error:", result.stderr)


if __name__ == "__main__":
    unittest.main()
