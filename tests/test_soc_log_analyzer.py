import csv
import json
import tempfile
import unittest
from pathlib import Path

from src.soc_log_analyzer import (
    AuthEvent,
    LogValidationError,
    analyze_events,
    load_events,
    write_reports,
)


def event(minute, status, source_ip="192.0.2.1", username="test-user"):
    from datetime import datetime, timezone

    return AuthEvent(
        timestamp=datetime(2026, 1, 1, 12, minute, tzinfo=timezone.utc),
        username=username,
        source_ip=source_ip,
        status=status,
    )


class AnalyzeEventsTests(unittest.TestCase):
    def test_counts_normal_authentication_activity(self):
        result = analyze_events(
            [event(0, "success"), event(1, "failed", "192.0.2.2")]
        )
        self.assertEqual(result["summary"]["successful_logins"], 1)
        self.assertEqual(result["summary"]["failed_logins"], 1)
        self.assertEqual(result["summary"]["alert_count"], 0)

    def test_detects_repeated_failures_from_same_ip(self):
        result = analyze_events([event(0, "failed"), event(1, "failed"), event(2, "failed")])
        alerts = result["alerts"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["alert_type"], "repeated_failures")
        self.assertEqual(alerts[0]["severity"], "LOW")
        self.assertEqual(alerts[0]["event_count"], 3)

    def test_continued_failures_escalate_one_alert(self):
        result = analyze_events([event(minute, "failed") for minute in range(5)])
        repeated_alerts = [
            alert
            for alert in result["alerts"]
            if alert["alert_type"] == "repeated_failures"
        ]
        self.assertEqual(len(repeated_alerts), 1)
        self.assertEqual(repeated_alerts[0]["severity"], "HIGH")
        self.assertEqual(repeated_alerts[0]["event_count"], 5)

    def test_detects_success_after_repeated_failures(self):
        result = analyze_events(
            [
                event(0, "failed"),
                event(1, "failed"),
                event(2, "failed"),
                event(3, "success"),
            ]
        )
        alert = next(
            alert
            for alert in result["alerts"]
            if alert["alert_type"] == "success_after_failures"
        )
        self.assertEqual(alert["severity"], "MEDIUM")
        self.assertEqual(alert["event_count"], 3)

    def test_failures_outside_window_do_not_accumulate(self):
        events = [
            event(0, "failed"),
            event(1, "failed"),
            event(2, "failed"),
            event(20, "failed"),
        ]
        result = analyze_events(events, window_minutes=10)
        self.assertEqual(result["summary"]["alert_count"], 1)


class LoadEventsTests(unittest.TestCase):
    def test_loads_valid_csv_and_rejects_malformed_row(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "auth.csv"
            path.write_text(
                "timestamp,username,source_ip,status\n"
                "not-a-time,user,192.0.2.1,failed\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(LogValidationError, "timestamp"):
                load_events(path)

    def test_rejects_password_fields_in_schema(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "auth.csv"
            path.write_text(
                "timestamp,username,source_ip,status,password\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(LogValidationError, "exactly"):
                load_events(path)

    def test_reports_are_written_as_csv_and_json(self):
        result = analyze_events([event(0, "failed"), event(1, "failed"), event(2, "failed")])
        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = Path(temp_dir) / "reports" / "alerts.csv"
            json_path = Path(temp_dir) / "reports" / "analysis.json"
            write_reports(result, csv_path, json_path)
            with csv_path.open(encoding="utf-8", newline="") as report:
                rows = list(csv.DictReader(report))
            self.assertEqual(rows[0]["alert_type"], "repeated_failures")
            self.assertEqual(json.loads(json_path.read_text(encoding="utf-8")), result)


if __name__ == "__main__":
    unittest.main()
