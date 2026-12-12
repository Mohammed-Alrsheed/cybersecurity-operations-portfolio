"""Offline correlation of sign-in evidence from local JSONL or CSV exports."""

import argparse
from collections import defaultdict
import csv
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path


FIELDS = ("event_id", "timestamp", "account", "source_ip", "outcome")


@dataclass(frozen=True)
class SignIn:
    event_id: str
    timestamp: datetime
    account: str
    source_ip: str
    outcome: str

    def evidence(self):
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat().replace("+00:00", "Z"),
            "outcome": self.outcome,
        }


def validate(row):
    if not isinstance(row, dict):
        raise ValueError("record must be an object")
    for key in FIELDS:
        if not isinstance(row.get(key), str) or not row[key].strip():
            raise ValueError(f"missing or invalid {key}")
    try:
        source_ip = str(ipaddress.ip_address(row["source_ip"].strip()))
        if "%" in source_ip:
            raise ValueError
    except ValueError:
        raise ValueError("invalid source_ip") from None
    try:
        value = row["timestamp"].strip()
        # Requiring T avoids silently accepting a date without a time.
        if "T" not in value:
            raise ValueError
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        timestamp = datetime.fromisoformat(value)
        if timestamp.utcoffset() is None:
            raise ValueError
        timestamp = timestamp.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("timestamp must be ISO 8601 with explicit timezone") from None
    outcome = row["outcome"].strip()
    if outcome not in ("failure", "success"):
        raise ValueError("outcome must be failure or success")
    return SignIn(row["event_id"].strip(), timestamp, row["account"].strip(),
                  source_ip, outcome)


def read_input(path, input_format):
    accepted = {}
    conflicts = set()
    duplicate_rows = 0
    issues = []
    with path.open(encoding="utf-8-sig", newline="") as stream:
        if input_format == "csv":
            reader = csv.DictReader(stream, strict=True)
            headers = reader.fieldnames or []
            if len(set(headers)) != len(headers) or not set(FIELDS).issubset(headers):
                raise ValueError("CSV header must contain all required fields once")

            def rows():
                # DictReader.line_num is the physical end line for a multiline record.
                for row in reader:
                    yield reader.line_num, row
        else:
            def rows():
                for line, raw in enumerate(stream, 1):
                    if raw.strip():
                        try:
                            yield line, json.loads(raw)
                        except json.JSONDecodeError:
                            issues.append({"line": line, "reason": "invalid JSON"})
        for line, row in rows():
            try:
                if isinstance(row, dict) and None in row:
                    raise ValueError("CSV record has extra columns")
                event = validate(row)
            except ValueError as exc:
                issues.append({"line": line, "reason": str(exc)})
                continue
            prior = accepted.get(event.event_id)
            if event.event_id in conflicts:
                issues.append({"line": line, "reason": "event_id is quarantined"})
            elif prior == event:
                duplicate_rows += 1
            elif prior is not None:
                conflicts.add(event.event_id)
                del accepted[event.event_id]
                issues.append({"line": line, "reason": "conflicting event_id; all copies excluded"})
            else:
                accepted[event.event_id] = event
    return list(accepted.values()), {
        "duplicate_rows": duplicate_rows,
        "conflicting_event_ids": sorted(conflicts),
        "issues": issues,
    }


def correlate(events, threshold, window_seconds):
    window = timedelta(seconds=window_seconds)
    groups = defaultdict(list)
    for event in events:
        groups[event.account, event.source_ip].append(event)
    alerts = []
    unmatched_failures = []
    successes_without_alert = []
    for (account, source_ip), group in sorted(groups.items()):
        group.sort(key=lambda event: (event.timestamp, event.event_id))
        pending = []
        i = 0
        while i < len(group):
            j = i + 1
            timestamp = group[i].timestamp
            while j < len(group) and group[j].timestamp == timestamp:
                j += 1
            batch = group[i:j]
            successes = [event for event in batch if event.outcome == "success"]
            if successes:
                # The lowest event ID is used for deterministic evidence when
                # several successes share the same timestamp.
                eligible = [event for event in pending if timestamp - event.timestamp <= window]
                success = successes[0]
                identity = {"account": account, "source_ip": source_ip}
                if len(eligible) >= threshold:
                    alerts.append({
                        **identity, "failure_count": len(eligible),
                        "timeline": [event.evidence() for event in eligible + [success]],
                    })
                    pending = pending[:len(pending) - len(eligible)]
                unmatched_failures.extend({**identity, **event.evidence()} for event in pending)
                extras = successes[1:] if len(eligible) >= threshold else successes
                successes_without_alert.extend({**identity, **event.evidence()} for event in extras)
                pending = []
            # A failure at the same time as a success has unknown ordering;
            # never use it as evidence for that success.
            pending.extend(event for event in batch if event.outcome == "failure")
            i = j
        unmatched_failures.extend(
            {"account": account, "source_ip": source_ip, **event.evidence()} for event in pending
        )
    return {
        "alerts": alerts,
        "unmatched_failures": unmatched_failures,
        "successes_without_alert": successes_without_alert,
    }


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="local .jsonl or .csv file")
    parser.add_argument("--format", choices=("jsonl", "csv"), help="override file extension")
    parser.add_argument("--min-failures", type=positive, default=3)
    parser.add_argument("--window-seconds", type=positive, default=300)
    args = parser.parse_args(argv)
    input_format = args.format or args.input.suffix.lower().removeprefix(".")
    if input_format not in ("jsonl", "csv"):
        parser.error("use a .jsonl or .csv file, or specify --format")
    try:
        events, quality = read_input(args.input, input_format)
        results = correlate(events, args.min_failures, args.window_seconds)
    except (OSError, UnicodeError, ValueError, OverflowError, csv.Error) as exc:
        parser.exit(2, f"Input error: {exc}\n")
    print(json.dumps({
        "rule": {"min_failures": args.min_failures, "window_seconds": args.window_seconds},
        "quality": {"valid_unique_events": len(events), **quality},
        **results,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
