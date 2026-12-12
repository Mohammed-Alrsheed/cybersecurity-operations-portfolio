# Access Review Workbench

An offline, read-only identity governance exercise. The workbench reconciles an identity roster with a service entitlement inventory, then gives a reviewer prioritized findings, the evidence behind each finding, and a suggested next step. It does not grant, revoke, or modify access. Every account, service and approval reference in this project is fictional.

## Quick demo

Python 3.10+; no installation or third-party dependencies. From this folder:

```sh
python3 access_review.py --identities demo_identities.csv \
  --grants demo_grants.csv --exceptions demo_exceptions.csv \
  --as-of 2026-12-12
python3 -m unittest -v test_access_review.py
```

The report goes to standard output. See [sample_report.json](sample_report.json) for the complete demo result: **7 grants, 9 open findings, 1 deferred finding**. These are findings, not distinct accounts. Start with the two open critical findings: for instance, `fic-flint` is listed as departed but retains an admin grant. Verify the roster and entitlement against their source records, and ask the authorized access team for a decision. Separately, `fic-river` has the same reader role on two services; the approved exception defers the finding on only one of them.

## Input contract

Use the demo files as templates. All CSVs require their headers in the indicated order; use a header-only file if there are no records of that type. Dates are UTC calendar dates in `YYYY-MM-DD`; choose the same snapshot date when comparing runs.

| File | Columns | Unique key |
| --- | --- | --- |
| Identities | `account_id,status` | Account |
| Grants | `account_id,service,role,privileged,owner_id,last_verified` | Account + service + role |
| Exceptions | `account_id,service,role,finding,expires_on,approval_ref` | Grant key + finding |

Identifiers use exact lowercase matching. Status is `active`, `disabled`, or `departed`; privilege is explicitly `true` or `false`. An empty owner or verification date means none was recorded. Malformed rows, duplicates, future verification dates, and exceptions referencing an absent grant reject the run with exit code 2 and no report. Findings do not make the command fail; valid reviews exit with code 0.

## Review policy

| Priority | Finding | Rule |
| --- | --- | --- |
| Critical | Inactive identity retains privilege | A disabled or departed identity has a grant marked privileged. |
| High | Unknown account | The granted account does not exist in the identity roster. |
| High | Unaccountable owner | The owner is absent, unknown, inactive, or the same account as the grantee. |
| Medium | Stale review | No last verification date, or age is at least 90 calendar days. Use `--stale-days` to change the threshold. |

Findings are independent. Open findings sort first by severity, followed by deferred findings. Only `stale_review` can be deferred. An exception applies to one exact account/service/role combination and is valid **through** its listed expiry date. Expired exceptions remain visible as evidence and leave findings open. An exception for an existing grant that has no matching finding is listed separately for cleanup, not counted as a deferred finding.

## Limits

This is a point-in-time review, not a live inventory or compliance certification. It trusts the supplied CSV snapshots, dates, reported privilege flag and approval reference; it cannot verify the approval itself or discover group inheritance, role permissions, account purpose, or effective permissions. It does not raise an inactive-identity finding for nonprivileged grants under this sample policy. Treat findings as leads, verify the source evidence, route decisions to the owners, and rerun against a fresh snapshot after authorized remediation. Do not include credentials or real account exports in this portfolio.
