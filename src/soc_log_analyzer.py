#!/usr/bin/env python3
"""Analyze synthetic authentication CSV logs for suspicious activity."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Iterable


REQUIRED_FIELDS = ("timestamp", "username", "source_ip", "status")
MAX_INPUT_BYTES = 10 * 1024 * 1024
MAX_ROWS = 100_000
MAX_USERNAME_LENGTH = 128


class LogValidationError(ValueError):
    """Raised when an input log cannot be safely or consistently analyzed."""


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    username: str
    source_ip: str
    status: str


@dataclass(frozen=True)
class Alert:
    severity: str
    alert_type: str
    source_ip: str
    timestamp: str
    event_count: int
    message: str


def _parse_timestamp(value: str, row_number: int) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise LogValidationError(
            f"row {row_number}: invalid ISO 8601 timestamp"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise LogValidationError(
            f"row {row_number}: timestamp must include a timezone"
        )
    return parsed.astimezone(timezone.utc)


def load_events(path: Path) -> list[AuthEvent]:
    """Read and validate a bounded CSV file; reject any fields outside the schema."""
    try:
        size = path.stat().st_size
        if size > MAX_INPUT_BYTES:
            raise LogValidationError(
                f"input exceeds the {MAX_INPUT_BYTES // (1024 * 1024)} MiB size limit"
            )
        with path.open("r", encoding="utf-8-sig", newline="") as source:
            reader = csv.DictReader(source)
            headers = reader.fieldnames
            if headers is None:
                raise LogValidationError("input is empty or has no CSV header")
            if len(headers) != len(set(headers)):
                raise LogValidationError("CSV header contains duplicate fields")
            if tuple(headers) != REQUIRED_FIELDS:
                raise LogValidationError(
                    "CSV header must be exactly: " + ",".join(REQUIRED_FIELDS)
                )

            events: list[AuthEvent] = []
            for row_number, row in enumerate(reader, start=2):
                if row_number - 1 > MAX_ROWS:
                    raise LogValidationError(
                        f"input exceeds the {MAX_ROWS} row limit"
                    )
                if None in row or any(value is None for value in row.values()):
                    raise LogValidationError(
                        f"row {row_number}: missing or extra CSV values"
                    )
                username = row["username"].strip()
                if not username or len(username) > MAX_USERNAME_LENGTH:
                    raise LogValidationError(
                        f"row {row_number}: username must be 1-"
                        f"{MAX_USERNAME_LENGTH} characters"
                    )
                try:
                    source_ip = str(ip_address(row["source_ip"].strip()))
                except ValueError as exc:
                    raise LogValidationError(
                        f"row {row_number}: invalid source IP address"
                    ) from exc
                status = row["status"].strip().lower()
                if status not in {"success", "failed"}:
                    raise LogValidationError(
                        f"row {row_number}: status must be success or failed"
                    )
                events.append(
                    AuthEvent(
                        timestamp=_parse_timestamp(row["timestamp"], row_number),
                        username=username,
                        source_ip=source_ip,
                        status=status,
                    )
                )
    except OSError as exc:
        raise LogValidationError(f"cannot read input file: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise LogValidationError("input must be valid UTF-8 CSV") from exc
    except csv.Error as exc:
        raise LogValidationError(f"invalid CSV: {exc}") from exc

    return sorted(events, key=lambda event: event.timestamp)


def _format_timestamp(value: datetime) -> str:
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def analyze_events(
    events: Iterable[AuthEvent],
    window_minutes: int = 10,
    medium_failures: int = 3,
    high_failures: int = 5,
) -> dict:
    """Count logins and detect failure bursts and successes after those bursts."""
    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")
    if medium_failures < 2:
        raise ValueError("medium_failures must be at least 2")
    if high_failures < medium_failures:
        raise ValueError("high_failures must be >= medium_failures")

    ordered = sorted(events, key=lambda event: event.timestamp)
    counts = Counter(event.status for event in ordered)
    by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in ordered:
        by_ip[event.source_ip].append(event)

    window = timedelta(minutes=window_minutes)
    alerts: list[Alert] = []
    for source_ip, ip_events in sorted(by_ip.items()):
        failures: deque[AuthEvent] = deque()
        active_failure_alert: int | None = None

        for event in ip_events:
            cutoff = event.timestamp - window
            while failures and failures[0].timestamp < cutoff:
                failures.popleft()
            if not failures:
                active_failure_alert = None

            if event.status == "failed":
                failures.append(event)
                if len(failures) >= medium_failures:
                    severity = "HIGH" if len(failures) >= high_failures else "LOW"
                    alert = Alert(
                        severity=severity,
                        alert_type="repeated_failures",
                        source_ip=source_ip,
                        timestamp=_format_timestamp(event.timestamp),
                        event_count=len(failures),
                        message=(
                            f"{len(failures)} failed logins from this IP "
                            f"within {window_minutes} minutes"
                        ),
                    )
                    if active_failure_alert is None:
                        alerts.append(alert)
                        active_failure_alert = len(alerts) - 1
                    else:
                        alerts[active_failure_alert] = alert
            elif len(failures) >= medium_failures:
                severity = "HIGH" if len(failures) >= high_failures else "MEDIUM"
                alerts.append(
                    Alert(
                        severity=severity,
                        alert_type="success_after_failures",
                        source_ip=source_ip,
                        timestamp=_format_timestamp(event.timestamp),
                        event_count=len(failures),
                        message=(
                            "Successful login followed "
                            f"{len(failures)} failed logins from this IP "
                            f"within {window_minutes} minutes"
                        )
                    )
                )
            if event.status == "success":
                failures.clear()
                active_failure_alert = None

    alerts.sort(key=lambda alert: (alert.timestamp, alert.source_ip, alert.alert_type))
    return {
        "summary": {
            "total_events": len(ordered),
            "successful_logins": counts["success"],
            "failed_logins": counts["failed"],
            "unique_source_ips": len(by_ip),
            "alert_count": len(alerts),
            "window_minutes": window_minutes,
            "medium_failures": medium_failures,
            "high_failures": high_failures,
        },
        "alerts": [asdict(alert) for alert in alerts],
    }


def write_reports(result: dict, csv_path: Path, json_path: Path) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    fields = (
        "severity",
        "alert_type",
        "source_ip",
        "timestamp",
        "event_count",
        "message",
    )
    with csv_path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        writer.writerows(result["alerts"])
    with json_path.open("w", encoding="utf-8", newline="") as output:
        json.dump(result, output, indent=2)
        output.write("\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze synthetic authentication CSV logs for suspicious activity."
    )
    parser.add_argument("input", type=Path, help="path to a validated authentication CSV")
    parser.add_argument(
        "--window-minutes", type=int, default=10,
        help="rolling detection window in minutes (default: 10)",
    )
    parser.add_argument(
        "--medium-failures", type=int, default=3,
        help="minimum failures for a repeated-failure alert (default: 3)",
    )
    parser.add_argument(
        "--high-failures", type=int, default=5,
        help="minimum failures for HIGH repeated-failure severity (default: 5)",
    )
    parser.add_argument(
        "--csv-report", type=Path, default=Path("reports/alerts.csv"),
        help="CSV alert report path (default: reports/alerts.csv)",
    )
    parser.add_argument(
        "--json-report", type=Path, default=Path("reports/analysis.json"),
        help="JSON analysis report path (default: reports/analysis.json)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        events = load_events(args.input)
        result = analyze_events(
            events,
            window_minutes=args.window_minutes,
            medium_failures=args.medium_failures,
            high_failures=args.high_failures,
        )
        write_reports(result, args.csv_report, args.json_report)
    except (LogValidationError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    summary = result["summary"]
    print("SOC Log Analyzer")
    print(f"Events analyzed:       {summary['total_events']}")
    print(f"Successful logins:     {summary['successful_logins']}")
    print(f"Failed logins:         {summary['failed_logins']}")
    print(f"Unique source IPs:     {summary['unique_source_ips']}")
    print(f"Alerts generated:      {summary['alert_count']}")
    for alert in result["alerts"]:
        print(
            f"  [{alert['severity']}] {alert['alert_type']} "
            f"{alert['source_ip']} at {alert['timestamp']} "
            f"({alert['event_count']} failures)"
        )
    print(f"CSV report:            {args.csv_report}")
    print(f"JSON report:           {args.json_report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
