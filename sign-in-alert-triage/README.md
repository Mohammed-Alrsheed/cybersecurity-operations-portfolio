# Sign-in Alert Triage

A small defensive CLI for reviewing a saved sign-in export. It identifies repeated failures followed by a successful sign-in on the same account and source IP, then shows the event IDs behind each alert. It works offline and does not access or act on accounts or systems. The examples are hand-authored fictional events using documentation IP ranges.

## Run

Python 3.10+, standard library only. From this directory:

```sh
python3 signin_triage.py sample_signins.jsonl
python3 signin_triage.py sample_signins.csv
python3 signin_triage.py sample_signins.jsonl --min-failures 3 --window-seconds 300 > report.json
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v
```

Input is UTF-8 CSV with headers or JSONL with one object per line. The extension selects the format, or use `--format jsonl` / `--format csv`. Each row requires five strings: `event_id`, `timestamp` (ISO 8601 with explicit timezone), `account`, `source_ip` (IPv4 or IPv6), and `outcome` (`failure` or `success`). Use stable IDs unique within the export. Account matching is case-sensitive after trimming surrounding whitespace. IP addresses and timestamps are normalized before comparing events.

## Rule and report

- The default threshold is three distinct failures in the five minutes before a success, on the same account and source IP. The five-minute boundary is inclusive. Failures with the same timestamp as a success do not count for it because their order is unknown.
- A success resets previous failures for its account/IP pair, including when it does not trigger an alert. If multiple successes are recorded at exactly the same instant for a pair, only the lowest event ID can anchor an alert; the others appear under `successes_without_alert`.
- `alerts` includes a chronological timeline with the qualifying failures and the anchor success. `unmatched_failures` includes failures not used as evidence, including subthreshold failures, stale failures, and failures for pairs without a later success. `successes_without_alert` is not a list of verified benign sign-ins.
- Exact duplicates of normalized evidence are counted once. If one event ID has conflicting evidence, every copy of that ID is excluded. Invalid rows are reported with their line number and skipped when the file is still parseable. Unreadable files, missing CSV headers and structural CSV parsing errors exit with code 2 rather than produce a partial report. Successful execution exits with code 0 even if it finds alerts or skips invalid rows.

## Example triage case

The [sample report](sample_report.json) flags the successful event `E04`. The results for all three successful sign-ins show how the correlation rule handles distinct accounts, sources, and duplicate events.

- **E04:** E01, E02 and E03 are three distinct failures for the same account and IP. E01 is exactly five minutes earlier, so it counts. The repeated E02 adds no evidence.
- **E06:** E05 is the only preceding failure for that pair. A password typo followed by a normal sign-in is a plausible explanation, not a finding established by this data.
- **E08:** E07 is a failure on the same account but from a different IP. The report leaves E07 unmatched rather than combining events from different IPs. E09 has no timezone, so the report excludes it.

**Operational follow-up:** The anchor event ID (`E04` here) links the alert to an existing, authorized identity audit record. The authentication and MFA result, if recorded, and a comparison with recent known-good devices or sessions help determine whether to escalate. The failure count alone does not establish compromise.

## Limits

A shared IP can group unrelated activity, and a changing IP can split related activity. The rule does not detect patterns spread across accounts or IPs, or sign-ins with too few recorded failures. Export gaps, clock skew, and coarse timestamps can change the result. This is a small in-memory tool, not a streaming detector, and it assumes the export is trustworthy. An alert is a lead, not proof of compromise; no alert is not proof of safety.
