# Three-minute portfolio walkthrough

## 1. Start with coverage, not code

Open the [Endpoint Coverage Auditor](endpoint-coverage-auditor/). Use its sample dashboard to answer: **Which gaps would I work first, and which rows need better evidence before I open a ticket?**

- **One gap in the demo:** `SYN-02` is high criticality and has no qualifying network-logging evidence. Explain who you would ask to verify the export and what you would look for.
- **One ambiguous row:** `DEMO-06` maps to both `SYN-03` and `SYN-04`. Show why that single observation verifies neither asset.
- **One policy choice:** show why a control that applies to one asset class might be out of scope for another. Coverage is only useful if the denominator reflects the actual policy.

## 2. Show a second workflow for the role

| Interview focus | Pick | Demo question |
| --- | --- | --- |
| Alert triage | [Sign-in Alert Triage](sign-in-alert-triage/) | What would you verify before escalating a suspicious sign-in? |
| Phishing triage | [Email Header Triage](email-header-triage/) | Which verdict comes from a trusted system, and which is only a sender claim? |
| AppSec or security engineering | [AppSec Release Gate](appsec-release-gate/) | Why should a release with no reported findings still block when evidence is missing? |
| Access governance | [Access Review Workbench](access-review-workbench/) | How can a scoped exception defer one finding but leave another open? |

## 3. End with a limitation

These are fictional, offline labs. In production, validate data scope and freshness, confirm the relevant owner, and tune thresholds before using these outputs to drive a decision. Describe the lab as a portfolio demonstration, not a production deployment.
