#!/usr/bin/env python3
"""Read three fictional CSV inventories and emit a read-only access review."""
import argparse
import csv
import json
import re
import sys
from datetime import date
from pathlib import Path


class InputError(ValueError):
    """Input cannot be reconciled unambiguously."""


SCHEMAS = {
    "identities": ("account_id", "status"),
    "grants": ("account_id", "service", "role", "privileged", "owner_id", "last_verified"),
    "exceptions": ("account_id", "service", "role", "finding", "expires_on", "approval_ref"),
}
POLICY = {
    "unknown_account": ("high", "Trace the account to an authoritative identity record; route unresolved access to security."),
    "inactive_privilege": ("critical", "Confirm the offboarding or suspension record and request a privilege decision from the access team."),
    "unaccountable_owner": ("high", "Have the service team name an active, distinct reviewer."),
    "stale_review": ("medium", "Ask the owner to verify the grant against current duties and record a decision."),
}
EXCEPTIONABLE = {"stale_review"}
PRIORITY = {"critical": 0, "high": 1, "medium": 2}
TOKEN = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")
REFERENCE = re.compile(r"[A-Z][A-Z0-9-]{0,39}\Z")


def parse_date(value):
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValueError("expected a date in YYYY-MM-DD format")
    return date.fromisoformat(value)


def token(row, field, optional=False):
    if optional and not row[field]:
        return
    if not TOKEN.fullmatch(row[field]):
        raise ValueError(f"{field} must be a lowercase identifier (letters, numbers, '.', '_' or '-')")


def read_rows(path, fields):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        if tuple(next(reader, ())) != fields:
            raise InputError(f"{path}: expected CSV header {','.join(fields)}")
        for values in reader:
            line = reader.line_num
            if len(values) != len(fields) or any(v != v.strip() or "\n" in v or "\r" in v for v in values):
                raise InputError(f"{path}:{line}: unexpected field count, outer whitespace or multiline field")
            yield line, dict(zip(fields, values))


def load(path, kind, as_of):
    items = {}
    for line, row in read_rows(path, SCHEMAS[kind]):
        try:
            token(row, "account_id")
            if kind == "identities":
                key = row["account_id"]
                if row["status"] not in {"active", "disabled", "departed"}:
                    raise ValueError("status must be active, disabled or departed")
            else:
                for field in ("service", "role"):
                    token(row, field)
                key = tuple(row[f] for f in ("account_id", "service", "role"))
                if kind == "grants":
                    token(row, "owner_id", optional=True)
                    if row["privileged"] not in {"true", "false"}:
                        raise ValueError("privileged must be true or false")
                    if row["last_verified"] and parse_date(row["last_verified"]) > as_of:
                        raise ValueError("last_verified cannot be after --as-of")
                else:
                    if row["finding"] not in EXCEPTIONABLE:
                        raise ValueError("only stale_review exceptions are supported")
                    key += (row["finding"],)
                    parse_date(row["expires_on"])
                    if not REFERENCE.fullmatch(row["approval_ref"]):
                        raise ValueError("approval_ref must be an uppercase reference")
            if key in items:
                raise ValueError("duplicate record key")
        except ValueError as error:
            raise InputError(f"{path}:{line}: {error}") from error
        items[key] = row
    return items


def reconcile(identities, grants, exceptions, as_of, stale_days):
    for key in exceptions:
        if key[:3] not in grants:
            raise InputError(f"exception points to an absent grant: {'/'.join(key[:3])}")
    findings = []
    used_exceptions = set()
    for key, grant in grants.items():
        account, service, role = key
        status = identities.get(account, {}).get("status")
        owner = grant["owner_id"]
        owner_status = identities.get(owner, {}).get("status")
        last_verified = grant["last_verified"]
        age = (as_of - parse_date(last_verified)).days if last_verified else None
        flagged = []
        if status is None:
            flagged.append(("unknown_account", {"identity_status": None, "privileged": grant["privileged"] == "true"}))
        elif status != "active" and grant["privileged"] == "true":
            flagged.append(("inactive_privilege", {"identity_status": status, "privileged": True}))
        if not owner or owner_status != "active" or owner == account:
            reason = ("missing" if not owner else "self-review" if owner == account
                      else "unknown" if owner_status is None else "not-active")
            flagged.append(("unaccountable_owner", {
                "owner_id": owner or None, "owner_status": owner_status, "reason": reason,
            }))
        if age is None or age >= stale_days:
            flagged.append(("stale_review", {
                "last_verified": last_verified or None, "age_days": age, "threshold_days": stale_days,
            }))
        for finding, evidence in flagged:
            severity, next_step = POLICY[finding]
            record = dict(account_id=account, service=service, role=role, finding=finding,
                          severity=severity, state="open", evidence=evidence, next_step=next_step)
            exception_key = key + (finding,)
            exception = exceptions.get(exception_key)
            if exception:
                used_exceptions.add(exception_key)
                current = parse_date(exception["expires_on"]) >= as_of
                record["exception"] = {
                    "approval_ref": exception["approval_ref"], "expires_on": exception["expires_on"],
                    "state": "current" if current else "expired",
                }
                if current:
                    record["state"] = "deferred"
                    record["next_step"] = "Reassess at expiration or sooner if the approved scope changes."
            findings.append(record)
    findings.sort(key=lambda f: (f["state"] != "open", PRIORITY[f["severity"]],
                                 f["account_id"], f["service"], f["role"], f["finding"]))
    return dict(
        as_of=as_of.isoformat(), stale_days=stale_days,
        summary=dict(grants_reviewed=len(grants),
                     open_findings=sum(f["state"] == "open" for f in findings),
                     deferred_findings=sum(f["state"] == "deferred" for f in findings)),
        findings=findings,
        unmatched_exceptions=[exceptions[key] for key in sorted(set(exceptions) - used_exceptions)],
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in SCHEMAS:
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--as-of", required=True, help="snapshot date in YYYY-MM-DD format")
    parser.add_argument("--stale-days", type=int, default=90, help="positive review age limit (default: 90)")
    args = parser.parse_args(argv)
    try:
        as_of = parse_date(args.as_of)
        if args.stale_days < 1:
            raise ValueError("--stale-days must be positive")
        data = {name: load(getattr(args, name), name, as_of) for name in SCHEMAS}
        report = reconcile(**data, as_of=as_of, stale_days=args.stale_days)
    except (ValueError, OSError, csv.Error) as error:
        print(f"Input error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
