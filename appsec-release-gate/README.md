# AppSec Release Gate

An offline Python CLI that turns **existing** AppSec evidence and findings into a reproducible release decision. It catches a common process failure: an empty findings list does not mean a release is safe if a required review is missing.

This is **not a vulnerability scanner**. It does not inspect source code, packages, applications or endpoints, make network requests, reproduce findings, or infer that an artifact is genuine from its reference. All examples are synthetic. In a real system, feed it normalized outputs from trusted producers and validate provenance and authorization upstream.

## Run the demo

Python 3.10+, standard library only. Run from this folder:

```sh
python3 release_gate.py --policy sample-policy.json --release sample-release.json --exceptions sample-exceptions.json --as-of 2026-01-15
```

See [demo-output.txt](demo-output.txt) for the full output. The high finding has an active exception, the medium finding still needs review, and all required evidence is present: **REVIEW** (exit 1). Change only the date to `2026-02-01` and the exception has expired: **BLOCK** (exit 2).

| Exit | Result | What it means |
|---:|---|---|
| 0 | PASS | All required evidence is present; no findings require review or block the release under this policy. |
| 1 | REVIEW | Nothing blocks, but at least one finding requires human review. This is not a release approval. |
| 2 | BLOCK | A required artifact is missing or an unwaived finding blocks release. |
| 3 | INPUT ERROR | A file, schema, or CLI argument is invalid. No release decision is emitted. |

## Input contract and decision rules

- **Policy:** names one or more required evidence types, maps each supported severity (`critical`, `high`, `medium`, `low`, `info`) to an action, and lists which blocking severities can be waived. The sample policy permits waiving high, not critical.
- **Release:** one service, one release ID, evidence records with a type and an artifact reference, and current findings from those artifacts. Each finding has a unique ID, severity and evidence type matching an artifact on that release. An evidence record attests that the artifact is available; omit it when missing. Use an explicit empty findings list when no current findings are reported.
- **Exceptions:** each has one exact, case-sensitive finding ID and service pair, approval reference and effective date, and expiry. Pass `[]` when none are approved. The date supplied to `--as-of` must satisfy `approved_on <= as_of < expires_on` in UTC. An eligible exception changes only its one finding from BLOCK to PASS; it cannot waive missing evidence or a review. This demo scopes exceptions to the finding and service, not a specific release; upstream IDs must be stable and not reused for different findings.
- **Decision:** BLOCK takes precedence over REVIEW and PASS. Missing required evidence blocks even with zero findings. Unknown keys, duplicate IDs within a scope, and invalid values are rejected rather than silently ignored. Identifiers are 1–80 ASCII letters, digits, periods, underscores, or hyphens and start with a letter or digit.

In a pipeline, advance automatically only on exit 0. Route exit 1 to review, fix the control or finding on exit 2, and fix the input workflow on exit 3. Protect the policy, decision date and exception register from untrusted writers; an approval reference is not independent proof of approval.

## Verify

```sh
python3 -m unittest -v test_release_gate
```

The suite invokes the real CLI with temporary inputs and checks decisions, evidence handling, exception scope and dates, and malformed input behavior.
