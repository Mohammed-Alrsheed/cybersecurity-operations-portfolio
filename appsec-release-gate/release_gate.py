"""Evaluate existing, normalized release evidence without scanning."""
import argparse
from datetime import date
import json
from pathlib import Path
import re
import sys

SEVERITIES = {"critical", "high", "medium", "low", "info"}
EXIT_CODES = {"PASS": 0, "REVIEW": 1, "BLOCK": 2}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"),
                          object_pairs_hook=unique_object,
                          parse_constant=reject_constant)
    except (OSError, ValueError) as error:
        raise ValueError(f"{path}: {error}") from error


def expect_keys(obj, keys, label):
    if not isinstance(obj, dict) or obj.keys() != set(keys):
        raise ValueError(f"{label}: expected exactly these fields: {', '.join(keys)}")


def name(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", value):
        raise ValueError(f"{label}: expected a 1–80 character identifier (letters, digits, _, ., -)")
    return value


def iso_date(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValueError(f"{label}: expected YYYY-MM-DD")
    try:
        return date.fromisoformat(value)
    except ValueError as error:
        raise ValueError(f"{label}: invalid date {value}") from error


def array(value, label):
    if not isinstance(value, list):
        raise ValueError(f"{label}: expected an array")
    return value


def names(value, label):
    items = [name(x, label) for x in array(value, label)]
    if len(items) != len(set(items)):
        raise ValueError(f"{label}: duplicate identifiers")
    return set(items)


def unique_index(items, fields, label):
    result = {}
    for item in items:
        key = tuple(item[field] for field in fields)
        if key in result:
            raise ValueError(f"{label}: duplicate identifier: {' / '.join(key)}")
        result[key] = item
    return result


def parse_policy(policy):
    expect_keys(policy, ("required_evidence", "severity_actions", "waivable_severities"), "policy")
    required = names(policy["required_evidence"], "policy.required_evidence")
    if not required:
        raise ValueError("policy.required_evidence: cannot be empty")
    actions = policy["severity_actions"]
    expect_keys(actions, sorted(SEVERITIES), "policy.severity_actions")
    if any(action not in ("PASS", "REVIEW", "BLOCK") for action in actions.values()):
        raise ValueError("policy.severity_actions: action must be PASS, REVIEW or BLOCK")
    waivable = names(policy["waivable_severities"], "policy.waivable_severities")
    if not waivable <= {severity for severity, action in actions.items() if action == "BLOCK"}:
        raise ValueError("policy.waivable_severities: only BLOCK severities can be waived")
    return required, actions, waivable


def parse_release(release):
    expect_keys(release, ("release_id", "service", "evidence", "findings"), "release")
    for field in ("release_id", "service"):
        name(release[field], f"release.{field}")
    for item in array(release["evidence"], "release.evidence"):
        expect_keys(item, ("type", "artifact_ref"), "evidence entry")
        name(item["type"], "evidence.type")
        name(item["artifact_ref"], "evidence.artifact_ref")
    evidence = unique_index(release["evidence"], ("type",), "release.evidence")
    for item in array(release["findings"], "release.findings"):
        expect_keys(item, ("id", "severity", "evidence_type"), "finding")
        name(item["id"], "finding.id")
        if name(item["severity"], "finding.severity") not in SEVERITIES:
            raise ValueError(f"finding {item['id']}: unknown severity")
        if (name(item["evidence_type"], "finding.evidence_type"),) not in evidence:
            raise ValueError(f"finding {item['id']}: evidence_type does not reference release evidence")
    findings = unique_index(release["findings"], ("id",), "release.findings")
    return evidence, findings


def parse_exceptions(exceptions):
    for item in array(exceptions, "exceptions"):
        expect_keys(item, ("finding_id", "service", "approved_on", "expires_on", "approval_ref"), "exception")
        for field in ("finding_id", "service", "approval_ref"):
            name(item[field], f"exception.{field}")
        approved = iso_date(item["approved_on"], "exception.approved_on")
        expires = iso_date(item["expires_on"], "exception.expires_on")
        if approved >= expires:
            raise ValueError("exception.approved_on must be before expires_on")
    return unique_index(exceptions, ("finding_id", "service"), "exceptions")


def evaluate(policy, release, exceptions, as_of):
    required, actions, waivable = parse_policy(policy)
    evidence, findings = parse_release(release)
    exceptions = parse_exceptions(exceptions)
    print(f"Release: {release['release_id']} | Service: {release['service']} | As of (UTC): {as_of}")
    missing = required - {kind for (kind,) in evidence}
    for kind in sorted(required):
        if kind in missing:
            print(f"  BLOCK   evidence {kind}: required artifact is missing")
        else:
            print(f"  PRESENT evidence {kind}: {evidence[(kind,)]['artifact_ref']}")

    counts = {"PASS": 0, "REVIEW": 0, "BLOCK": 0}
    for (identifier,), finding in sorted(findings.items()):
        severity = finding["severity"]
        action = actions[severity]
        exception = exceptions.get((identifier, release["service"]))
        note = "policy severity action"
        if exception:
            approved = iso_date(exception["approved_on"], "exception.approved_on")
            expires = iso_date(exception["expires_on"], "exception.expires_on")
            if severity not in waivable:
                note = "exception ignored: severity not waivable"
            elif as_of < approved:
                note = f"exception ignored: approval not yet effective ({approved})"
            elif as_of >= expires:
                note = f"exception ignored: expired ({expires}, exclusive)"
            else:
                action = "PASS"
                note = f"exception accepted: {exception['approval_ref']} (expires {expires}, exclusive)"
        counts[action] += 1
        print(f"  {action:<6}  finding {identifier} [{severity}, {finding['evidence_type']}]: {note}")
    decision = "BLOCK" if missing or counts["BLOCK"] else "REVIEW" if counts["REVIEW"] else "PASS"
    print(f"Decision: {decision} | missing evidence: {len(missing)} | "
          f"findings: {counts['PASS']} pass, {counts['REVIEW']} review, {counts['BLOCK']} block")
    return EXIT_CODES[decision]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--exceptions", required=True)
    parser.add_argument("--as-of", required=True, metavar="YYYY-MM-DD", help="explicit decision date in UTC")
    try:
        args = parser.parse_args(argv)
    except SystemExit as error:
        return 3 if error.code else 0
    try:
        return evaluate(read_json(args.policy), read_json(args.release),
                        read_json(args.exceptions), iso_date(args.as_of, "--as-of"))
    except ValueError as error:
        print(f"INPUT ERROR: {error}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
