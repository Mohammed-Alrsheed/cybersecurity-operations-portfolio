"""Triage normalized, fictional email header metadata without network access."""

import argparse
import json
import re
import sys
from pathlib import Path


RESULTS = {"pass", "fail", "none", "unknown"}
GATEWAY_FIELDS = ("spf", "dkim", "dmarc")
REQUIRED = {"id", "from_domain", "reply_to_domain", "trusted_gateway", "sender_claim"}
CASE_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}")
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN = re.compile(rf"{LABEL}(?:\.{LABEL})*\.example")


class InvalidInput(ValueError):
    """Input doesn't match the lab's normalized case schema."""


def object_without_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidInput(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def domain(value, field):
    if not isinstance(value, str):
        raise InvalidInput(f"{field} must be a fictional .example domain")
    normalized = value.lower().removesuffix(".")
    if not value.isascii() or len(normalized) > 253 or not DOMAIN.fullmatch(normalized):
        raise InvalidInput(f"{field} must be a fictional .example domain")
    return normalized


def validate_case(row, seen_ids):
    if not isinstance(row, dict) or row.keys() != REQUIRED:
        raise InvalidInput("expected exactly id, from_domain, reply_to_domain, trusted_gateway, sender_claim")
    case_id = row["id"]
    if not isinstance(case_id, str) or not CASE_ID.fullmatch(case_id):
        raise InvalidInput("id must be a 1-64 character ASCII lab identifier")
    if case_id in seen_ids:
        raise InvalidInput("duplicate case id")
    seen_ids.add(case_id)
    from_domain = domain(row["from_domain"], "from_domain")
    reply_domain = row["reply_to_domain"]
    if reply_domain is not None:
        reply_domain = domain(reply_domain, "reply_to_domain")
    gateway = row["trusted_gateway"]
    if gateway is not None:
        if not isinstance(gateway, dict) or gateway.keys() != set(GATEWAY_FIELDS):
            raise InvalidInput("trusted_gateway must be null or contain exactly spf, dkim, dmarc")
        if any(not isinstance(v, str) or v not in RESULTS for v in gateway.values()):
            raise InvalidInput("gateway verdicts must be pass, fail, none or unknown")
    claim = row["sender_claim"]
    if claim is not None and (not isinstance(claim, str) or claim not in RESULTS):
        raise InvalidInput("sender_claim must be null, pass, fail, none or unknown")
    return case_id, from_domain, reply_domain, gateway, claim


def analyze_case(case):
    case_id, from_domain, reply_domain, gateway, claim = case
    reply_check = (
        "not_present" if reply_domain is None else
        "same_domain" if reply_domain == from_domain else "different_domain"
    )
    if gateway is None:
        disposition = "needs_review"
        reason = "no_trusted_gateway_verdict"
        pivot = "Retrieve the matching delivery event from the receiving gateway's trusted records."
        action = "Do not clear the case based on the sender-supplied authentication claim."
    elif gateway["dmarc"] == "fail":
        disposition = "escalate"
        reason = "trusted_dmarc_fail"
        pivot = "Inspect the trusted delivery event for the gateway's DMARC alignment details."
        action = "Keep the case open and escalate for analyst review; do not label it confirmed phishing."
    elif gateway["dmarc"] != "pass":
        disposition = "needs_review"
        reason = "trusted_dmarc_inconclusive"
        pivot = "Check the receiving gateway's authentication verdict and reason for the missing or inconclusive DMARC result."
        action = "Leave the case open until the trusted evidence is sufficient."
    elif "pass" not in (gateway["spf"], gateway["dkim"]):
        disposition = "needs_review"
        reason = "dmarc_pass_without_observed_spf_or_dkim_pass"
        pivot = "Compare the normalized row with the original trusted delivery event."
        action = "Treat the verdicts as incomplete or inconsistent; do not clear the case."
    elif reply_check == "different_domain":
        disposition = "needs_review"
        reason = "different_reply_to_domain"
        pivot = "Check the sender and reply destination against approved internal service records."
        action = "Verify the destination via a known channel before replying."
    else:
        disposition = "low_signal"
        reason = "no_elevated_signal_in_checked_metadata"
        pivot = "If this was reported, review the trusted delivery event for any independent alerts."
        action = "Do not mark the message safe on header metadata alone."
    return {
        "id": case_id,
        "disposition": disposition,
        "reason": reason,
        "evidence": {
            "from_domain": from_domain,
            "reply_to_domain": reply_domain,
            "reply_to_check": reply_check,
            "trusted_gateway": (
                None if gateway is None else {k: gateway[k] for k in GATEWAY_FIELDS}
            ),
            "sender_claim": claim,
            "sender_claim_used": False,
        },
        "analyst_pivot": pivot,
        "recommended_next_step": action,
    }


def analyze_batch(data):
    if not isinstance(data, list) or not data:
        raise InvalidInput("expected a nonempty array of fictional cases")
    seen_ids = set()
    cases = []
    for i, row in enumerate(data, 1):
        try:
            cases.append(validate_case(row, seen_ids))
        except InvalidInput as exc:
            raise InvalidInput(f"case {i}: {exc}") from exc
    return [analyze_case(case) for case in cases]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", type=Path, metavar="CASES_JSON")
    args = parser.parse_args(argv)
    try:
        data = json.loads(args.cases.read_text(encoding="utf-8"), object_pairs_hook=object_without_duplicates)
        results = analyze_batch(data)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
