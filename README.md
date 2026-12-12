# Cybersecurity Operations Portfolio

Five offline Python labs for defensive security work. Start with the flagship **Endpoint Coverage Auditor**: it turns separate fictional inventories into a prioritized list of coverage gaps and shows the evidence for each decision.

| Project | What it does | Judgment it demonstrates |
| --- | --- | --- |
| [Endpoint Coverage Auditor](endpoint-coverage-auditor/) | Reconciles a reference inventory with independent control reports and produces a dashboard and evidence CSV. | Distinguishes a missing or stale control from an ambiguous match and applies the right policy to each asset class. |
| [Email Header Triage](email-header-triage/) | Explains authentication and reply-to signals in fictional metadata and identifies the next analyst check. | Separates trusted gateway evidence from sender-supplied claims. |
| [Sign-in Alert Triage](sign-in-alert-triage/) | Builds an evidence timeline by correlating fictional failures with a later success. | Surfaces a case for review without treating a pattern as proof of compromise. |
| [AppSec Release Gate](appsec-release-gate/) | Evaluates pre-existing fictional findings, required evidence, and expiring exceptions against a policy. | Keeps missing evidence separate from a verified release decision. |
| [Access Review Workbench](access-review-workbench/) | Checks fictional identities and grants for privilege, ownership, and exception issues. | Produces a review queue without changing anyone's access. |

**Flagship example:** The fictional demo checks 24 asset/control pairs. It counts 7 as covered and sends 6 to review instead of awarding unverified coverage. See the [coverage table](endpoint-coverage-auditor/coverage.csv) and [evidence ledger](endpoint-coverage-auditor/evidence.csv).

## Try the demos

Each project README includes a sample output, a short command, and an explanation of what the results do and do not prove. Use Python 3.10 or later; no packages, accounts, or network access are required. On Windows, replace `python3` in the examples with `py -3` if needed.

Run every test suite from the repository root:

```sh
python3 verify.py
```

[Three-minute walkthrough](PORTFOLIO-WALKTHROUGH.md)

All fixtures are fictional. These labs analyze supplied files offline; they do not scan systems, send email, attempt authentication, or change access. Treat outputs as evidence for review, not production security decisions. The reference implementation was prepared with AI assistance.
