"""Offline, rule-based triage of a small CSV authentication-event export."""

import argparse
import csv
import ipaddress
import json
import sys
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

REQUIRED_COLUMNS = {"timestamp", "user", "source_ip", "outcome"}


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    user: str
    source_ip: str
    outcome: str


@dataclass(frozen=True)
class Finding:
    timestamp: str
    rule: str
    severity: str
    user: str
    source_ip: str
    failures: int
    window_minutes: int
    reason: str
    next_step: str


def load_events(path: Path) -> list[Event]:
    """Read and validate CSV; all timestamps must include an explicit offset."""
    events = []
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle, strict=True)
        columns = reader.fieldnames or []
        if set(columns) != REQUIRED_COLUMNS or len(columns) != len(REQUIRED_COLUMNS):
            raise ValueError("Expected CSV headers: timestamp,user,source_ip,outcome")
        for row in reader:
            try:
                if None in row or any(value is None for value in row.values()):
                    raise ValueError("wrong number of columns")
                raw_time = row["timestamp"].strip()
                timestamp = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
                if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                    raise ValueError("timestamp must include a UTC offset")
                user = row["user"].strip()
                if not user:
                    raise ValueError("empty user")
                if any(not char.isprintable() for char in user):
                    raise ValueError("user contains a control character")
                source_ip = str(ipaddress.ip_address(row["source_ip"].strip()))
                outcome = row["outcome"].strip().lower()
                if outcome not in {"success", "failure"}:
                    raise ValueError("outcome must be success or failure")
                events.append(Event(timestamp.astimezone(timezone.utc), user, source_ip, outcome))
            except ValueError as error:
                raise ValueError(f"CSV line {reader.line_num}: {error}") from error
    return events


def triage(events: Iterable[Event], threshold: int = 3, window_minutes: int = 5) -> list[Finding]:
    """Flag threshold crossings and a success following recent failures.

    A success clears that user/IP pair's failure history. Timestamp ties
    preserve CSV row order. Events exactly one window old are included.
    """
    if threshold < 1 or window_minutes < 1:
        raise ValueError("threshold and window_minutes must be positive integers")

    history = defaultdict(deque)
    findings = []
    window = timedelta(minutes=window_minutes)
    for event in sorted(events, key=lambda item: item.timestamp):
        key = event.user, event.source_ip
        recent = history[key]
        while recent and recent[0] < event.timestamp - window:
            recent.popleft()

        if event.outcome == "failure":
            recent.append(event.timestamp)
            if len(recent) == threshold:
                findings.append(Finding(
                    event.timestamp.isoformat(),
                    "REPEATED_FAILURES", "medium", *key, len(recent), window_minutes,
                    f"{len(recent)} failed logins from this user/IP pair within {window_minutes} minutes.",
                    "Review the login history and confirm whether the failures were expected.",
                ))
        elif event.outcome == "success":
            if len(recent) >= threshold:
                findings.append(Finding(
                    event.timestamp.isoformat(),
                    "SUCCESS_AFTER_FAILURES", "high", *key, len(recent), window_minutes,
                    f"A successful login followed {len(recent)} recent failures for the same user/IP pair.",
                    "Check authorization, MFA and related account activity before deciding on escalation.",
                ))
            # Start a new sequence after the successful login.
            del history[key]
        else:
            raise ValueError(f"Invalid event outcome: {event.outcome!r}")

    return findings


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Triage a local authentication CSV using explainable rules."
    )
    parser.add_argument("csv_file", type=Path, help="Local CSV file")
    parser.add_argument("--threshold", type=positive_int, default=3, help="Failures required (default 3)")
    parser.add_argument("--window", type=positive_int, default=5, help="Window in minutes (default 5)")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON")
    args = parser.parse_args(argv)
    try:
        events = load_events(args.csv_file)
        findings = triage(events, args.threshold, args.window)
    except (OSError, UnicodeError, csv.Error, ValueError, OverflowError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"events_reviewed": len(events), "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(f"Reviewed {len(events)} events; {len(findings)} findings.")
        for finding in findings:
            print(f"[{finding.severity.upper()}] {finding.rule} | {finding.timestamp}")
            print(f"  User: {finding.user} | Source: {finding.source_ip}")
            print(f"  Reason: {finding.reason}")
            print(f"  Next: {finding.next_step}")
        if not findings:
            print("No configured rules matched. This does not establish that the activity was safe.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
