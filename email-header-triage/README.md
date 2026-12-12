# Email Header Triage Lab

An offline, defensive SOC exercise: take a normalized set of fictional email header observations and produce a disposition with evidence, one analyst pivot, and a safe next step. Python 3.10+; no dependencies.

## Run the lab

From this directory:

```sh
python3 -B email_header_triage.py sample_cases.json
python3 -B -m unittest discover -v
```

The first command prints one JSON array to stdout. [sample_output.json](sample_output.json) is the expected result for [sample_cases.json](sample_cases.json). To reproduce and compare on a POSIX shell:

```sh
result="$(mktemp)"
python3 -B email_header_triage.py sample_cases.json > "$result" &&
  diff -u sample_output.json "$result"
rm -f "$result"
```

Read **reason** and **evidence** first, then follow **analyst_pivot**. For example, `auth-fail` reports trusted SPF pass but DMARC fail: a passing SPF check doesn't by itself establish alignment with the visible From domain. The sender-supplied pass is displayed, but never counted. The next pivot is the gateway's alignment details, not a message interaction.

## Input and trust boundary

Each JSON row contains a unique ASCII `id`, a `from_domain`, a `reply_to_domain` (or `null` when absent), a `trusted_gateway` object (or `null` if unavailable), and a `sender_claim` (sender-supplied DMARC assertion or `null`). The gateway object contains three verdicts: `spf`, `dkim`, and `dmarc`. Values are normalized to the input vocabulary `pass`, `fail`, `none`, or `unknown`. Domain inputs are limited to reserved `.example` names; case and a trailing dot are normalized. Invalid JSON, schemas, or duplicate keys/IDs produce a nonzero exit with an error on stderr and no partial report.

The lab assumes the person preparing the input obtained `trusted_gateway` from an authenticated receiving gateway log or export. The property name alone does not establish trust; never copy a sender-controlled header into it. Use `null` unless provenance is known. The program never contacts the gateway itself.

## Decision order

1. **Needs review:** No trusted gateway verdict. Sender claims cannot substitute.
2. **Escalate:** Trusted DMARC fail. Investigate alignment; this is not a phishing verdict.
3. **Needs review:** Trusted DMARC is inconclusive, or a pass is not supported by an observed SPF or DKIM pass in this normalized record.
4. **Needs review:** Reply-To domain differs from From. This may be legitimate; verify before replying.
5. **Low signal:** No elevated signal in the checked metadata. This does not mean safe. One mechanism can fail while the other passes and aligns.

This is not a raw-header parser, DNS checker, alignment calculator, or production detector. It does not evaluate forwarding context, sender reputation, message bodies, links, or attachments. Reply-To comparison is exact after normalization and does not infer shared ownership. Authentication can pass for mail that still warrants investigation.
