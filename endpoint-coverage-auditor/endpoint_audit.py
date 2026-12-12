#!/usr/bin/env python3
"""Reconcile endpoint coverage snapshots without contacting any system."""
import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path
import re
import sys

ASSET_FIELDS = ("asset_id", "hostname", "asset_class", "criticality")
OBS_FIELDS = ("observation_id", "control", "asset_id", "hostname", "last_seen")
COVERAGE_FIELDS = ASSET_FIELDS + (
    "control", "status", "priority", "last_seen", "evidence_ids", "reason", "next_action"
)
EVIDENCE_FIELDS = OBS_FIELDS + ("decision", "method", "candidate_ids", "timestamp_state", "reason")
CONTROL_DAYS = {"endpoint_protection": 2, "network_logging": 1, "patch_inventory": 7}
ASSET_CLASSES = {"server", "workstation", "network_appliance", "unknown"}
CRITICALITIES = {"high", "medium", "low", "unknown"}
STATUSES = ("covered", "missing", "stale", "unknown", "review", "not_applicable")
ACTIONS = {
    "covered": "", "not_applicable": "",
    "missing": "Check deployment and export scope; restore reporting if required.",
    "stale": "Check the last successful report and restore telemetry.",
    "review": "Resolve the identity mapping or asset classification before counting coverage.",
    "unknown": "Verify the source clock and export timestamps, then repeat the audit.",
}
SAFE_TOKEN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}\Z")
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def timestamp(value):
    """Require an explicit timezone and normalize to UTC."""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)", value):
        raise ValueError("expected an ISO-8601 timestamp with explicit offset")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def iso(value):
    return value.isoformat().replace("+00:00", "Z")


def asset_key(value):
    return value.casefold() if SAFE_TOKEN.fullmatch(value) else ""


def host_key(value):
    if not value.isascii():
        return ""
    host = value.casefold().removesuffix(".")
    labels = host.split(".")
    if len(labels) == 4 and all(label.isdecimal() for label in labels):
        return ""  # Dotted IPv4-shaped values must never act as hostnames.
    return host if len(host) <= 253 and all(HOST_LABEL.fullmatch(label) for label in labels) else ""


def load_csv(path, expected):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames is None or len(reader.fieldnames) != len(expected) or set(reader.fieldnames) != set(expected):
            raise ValueError(f"{path.name}: expected columns {', '.join(expected)}")
        rows = []
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"{path.name}:{reader.line_num}: wrong number of columns")
            rows.append({k: v.strip() for k, v in row.items()})
        return rows


def validate(assets, observations):
    if not assets:
        raise ValueError("asset inventory must not be empty")
    seen = set()
    for asset in assets:
        key = asset_key(asset["asset_id"])
        if not key or key in seen:
            raise ValueError("asset IDs must be valid and unique (case-insensitive)")
        seen.add(key)
        if asset["hostname"] and not host_key(asset["hostname"]):
            raise ValueError("invalid hostname in asset inventory")
        if asset["asset_class"] not in ASSET_CLASSES or asset["criticality"] not in CRITICALITIES:
            raise ValueError("unsupported asset class or criticality")
    seen.clear()
    for row in observations:
        key = asset_key(row["observation_id"])
        if not key or key in seen:
            raise ValueError("observation IDs must be valid and unique (case-insensitive)")
        seen.add(key)
        if row["control"] not in CONTROL_DAYS:
            raise ValueError("unsupported observation control")


def identify(row, by_id, by_host):
    raw_id, raw_host = row["asset_id"], row["hostname"]
    key_id, key_host = asset_key(raw_id), host_key(raw_host)
    id_hit = {by_id[key_id]} if key_id in by_id else set()
    host_hits = by_host.get(key_host, set())
    candidates = id_hit | host_hits
    if (raw_id and not key_id) or (raw_host and not key_host):
        return "review", "", candidates, "A supplied identifier is malformed."
    if id_hit:
        if not raw_host or id_hit <= host_hits:
            return "matched", "asset_id", id_hit, "Unique inventory ID; no contradictory hostname candidate."
        if not host_hits:
            return "review", "", candidates, "Supplied hostname is not in inventory; possible rename or export mismatch."
        return "review", "", candidates, "Supplied ID and hostname point to different assets."
    if raw_id and host_hits:
        return "review", "", candidates, "Supplied ID is unknown; hostname alone cannot override it."
    if len(host_hits) == 1:
        return "matched", "hostname", host_hits, "No ID supplied; canonical hostname is unique."
    if host_hits:
        return "review", "", candidates, "Hostname maps to more than one inventory asset."
    return "unmatched", "", candidates, "No supplied identifier resolves to an inventory asset."


def applicability(asset_class, control):
    if asset_class == "unknown":
        return None
    if control == "network_logging":
        return asset_class in {"server", "network_appliance"}
    return asset_class in {"server", "workstation"}


def priority(asset, status):
    if status in {"covered", "not_applicable"}:
        return "none"
    if asset["criticality"] == "high":
        return "P1" if status in {"missing", "stale"} else "P2"
    if asset["criticality"] in {"medium", "unknown"}:
        return "P2" if status in {"missing", "stale"} else "P3"
    return "P3"


def audit(assets, observations, as_of):
    validate(assets, observations)
    by_id = {asset_key(a["asset_id"]): a["asset_id"] for a in assets}
    by_host = defaultdict(set)
    for a in assets:
        if a["hostname"]:
            by_host[host_key(a["hostname"])].add(a["asset_id"])
    matched, review = defaultdict(list), defaultdict(list)
    evidence = []
    asset_by_id = {a["asset_id"]: a for a in assets}
    for row in sorted(observations, key=lambda r: r["observation_id"].casefold()):
        decision, method, candidates, reason = identify(row, by_id, by_host)
        raw_ts = row["last_seen"]
        date = None
        state = "blank"
        if raw_ts:
            try:
                date = timestamp(raw_ts)
                state = "valid" if date <= as_of else "future"
            except (ValueError, OverflowError):
                state = "invalid"
        obs_id, control = row["observation_id"], row["control"]
        if decision == "matched":
            asset_id = next(iter(candidates))
            if applicability(asset_by_id[asset_id]["asset_class"], control) is False:
                decision = "out_of_scope"
                reason += " Control does not apply to this asset class."
            else:
                matched[asset_id, control].append((obs_id, date if state == "valid" else None))
        elif decision == "review":
            for asset_id in candidates:
                review[asset_id, control].append(obs_id)
        evidence.append(dict(row, decision=decision, method=method, candidate_ids=";".join(sorted(candidates)),
                             timestamp_state=state, reason=reason))
    coverage = []
    for a in sorted(assets, key=lambda a: a["asset_id"].casefold()):
        for control, days in CONTROL_DAYS.items():
            key = a["asset_id"], control
            applicable = applicability(a["asset_class"], control)
            verified = matched[key]
            disputed = review[key]
            newest = max((date for _, date in verified if date is not None), default=None)
            if applicable is False:
                status, reason = "not_applicable", "Policy excludes this control for the asset class."
            elif applicable is None:
                status, reason = "review", "Asset class is unknown; applicability cannot be determined."
            elif newest is not None and as_of - newest <= timedelta(days=days):
                status, reason = "covered", f"Verified report within the {days}-day freshness window."
            elif disputed:
                status, reason = "review", "Unresolved identity evidence; no verified fresh report."
            elif newest is not None:
                status, reason = "stale", f"Verified report is older than {days} days."
            elif verified:
                status, reason = "unknown", "Matched reports have no usable non-future timestamp."
            else:
                status, reason = "missing", "No observation resolved to this asset and control."
            if status == "covered" and disputed:
                reason += " Separate disputed evidence remains in the evidence ledger."
            ids = sorted([obs_id for obs_id, _ in verified] + disputed)
            coverage.append(dict(a, control=control, status=status, priority=priority(a, status),
                                 last_seen=iso(newest) if newest else "", evidence_ids=";".join(ids),
                                 reason=reason, next_action=ACTIONS[status]))
    return coverage, evidence


def safe_cell(value):
    # Prevent an imported value from being interpreted as a spreadsheet formula.
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")) else value


def write_csv(path, rows, fields):
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: safe_cell(row[key]) for key in fields})


def dashboard(coverage, evidence, as_of):
    def table(headings, rows):
        head = "".join(f'<th scope="col">{escape(str(value))}</th>' for value in headings)
        body = "\n".join("<tr>" + "".join(f"<td>{escape(str(value))}</td>" for value in row) + "</tr>" for row in rows)
        return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"

    summaries = []
    for control, days in CONTROL_DAYS.items():
        counts = Counter(row["status"] for row in coverage if row["control"] == control)
        known_applicable = sum(counts.values()) - counts["not_applicable"] - sum(
            row["control"] == control and row["asset_class"] == "unknown" for row in coverage)
        rate = f'{counts["covered"] / known_applicable:.1%}' if known_applicable else "n/a"
        summaries.append([control, days, *(counts[s] for s in STATUSES), known_applicable, rate])
    queue = sorted((r for r in coverage if r["priority"] != "none"),
                   key=lambda r: (r["priority"], r["asset_id"].casefold(), r["control"]))
    disagreements = [r for r in evidence if r["decision"] != "matched" or r["timestamp_state"] != "valid"]
    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<title>Endpoint Coverage Audit</title><style>body{font:1rem system-ui;margin:2rem auto;padding:0 1rem;max-width:75rem;color:#172634;background:#f4f7fa}h1,h2{line-height:1.15}section{margin:2rem 0;overflow-x:auto}table{border-collapse:collapse;width:100%;background:white}td,th{text-align:left;padding:.55rem;border:1px solid #b9c5d0}th{background:#173852;color:white}tr:nth-child(even){background:#edf4fa}a{color:#08518d}</style></head><body>',
        "<h1>Endpoint Coverage Audit</h1>",
        f"<p>Snapshot: <time>{escape(iso(as_of))}</time>. Rates use assets of known, applicable classes; unresolved classification is shown as review but excluded from rates.</p>",
        '<p><a href="coverage.csv" download>Coverage CSV</a> · <a href="evidence.csv" download>Evidence CSV</a></p>',
        "<section><h2>Coverage summary</h2>",
        table(["Control", "Window (days)", *STATUSES, "Known applicable", "Coverage rate"], summaries),
        "</section><section><h2>Remediation queue</h2>",
        table(["Priority", "Asset", "Class", "Control", "Status", "Reason", "Action"],
              ([r[k] for k in ("priority","asset_id","asset_class","control","status","reason","next_action")] for r in queue)),
        "</section><section><h2>Evidence requiring attention</h2>",
        table(["Observation", "Control", "Decision", "Candidates", "Timestamp", "Reason"],
              ([r[k] for k in ("observation_id","control","decision","candidate_ids","timestamp_state","reason")] for r in disagreements)),
        "</section></body></html>",
    ]
    return "\n".join(parts) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true", help="Load the bundled fictional snapshots")
    parser.add_argument("--assets", type=Path)
    parser.add_argument("--observations", type=Path)
    parser.add_argument("--as-of", help="Explicit, timezone-aware ISO-8601 snapshot timestamp")
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.demo:
        if args.assets or args.observations or args.as_of:
            parser.error("--demo cannot be combined with input or snapshot overrides")
        root = Path(__file__).resolve().parent
        args.assets = root / "demo_assets.csv"
        args.observations = root / "demo_observations.csv"
        args.as_of = "2042-04-18T12:00:00Z"
    elif not (args.assets and args.observations and args.as_of):
        parser.error("provide --demo or all of --assets, --observations, and --as-of")
    outputs = {name: args.out_dir / name for name in ("coverage.csv", "evidence.csv", "index.html")}
    try:
        # No writes through an existing file (including hardlinks/symlinks) to input or output.
        for destination in outputs.values():
            if destination.exists() or destination.is_symlink():
                raise ValueError(f"output already exists: {destination.name}; choose a fresh destination")
        as_of = timestamp(args.as_of)
        coverage, evidence = audit(load_csv(args.assets, ASSET_FIELDS), load_csv(args.observations, OBS_FIELDS), as_of)
        args.out_dir.mkdir(parents=True, exist_ok=True)
        write_csv(outputs["coverage.csv"], coverage, COVERAGE_FIELDS)
        write_csv(outputs["evidence.csv"], evidence, EVIDENCE_FIELDS)
        with outputs["index.html"].open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(dashboard(coverage, evidence, as_of))
    except (OSError, csv.Error, ValueError, OverflowError) as exc:
        print(f"Audit failed: {exc}", file=sys.stderr)
        return 2
    print(f"Audited {len(coverage)} asset/control pairs and {len(evidence)} observations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
