# Endpoint Coverage Auditor

Reconcile an asset inventory with security-control exports to answer: **Which assets have recent, attributable telemetry, and which gaps should be investigated first?**

The auditor runs offline on CSV files and uses Python 3.10+ with no dependencies. It does not scan, authenticate to, or change any system. All bundled inputs and reports are fictional; hostnames use the reserved `.invalid` domain.

## Run the demo

```sh
python3 endpoint_audit.py --demo --out-dir /tmp/endpoint-coverage-demo
python3 -B -m unittest -v test_endpoint_audit
```

Open `index.html` in the output directory. Pick a fresh output directory each time; existing report files are never overwritten. The included [dashboard](index.html), [coverage CSV](coverage.csv), and [evidence CSV](evidence.csv) are the reproducible output of this demo.

| Control | Covered | Missing | Stale | Unknown time | Review | Not applicable | Coverage rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Endpoint protection | 3 | 1 | 1 | 0 | 2 | 1 | 50.0% (3/6) |
| Network logging | 2 | 1 | 0 | 1 | 2 | 2 | 40.0% (2/5) |
| Patch inventory | 2 | 1 | 1 | 1 | 2 | 1 | 33.3% (2/6) |

The demo reconciles 8 assets and 18 observations into 24 asset/control pairs. For example, `DEMO-06` lists a hostname shared by `SYN-03` and `SYN-04`, so it verifies neither. An independent record, `DEMO-07`, supplies the unique inventory ID and provides coverage for `SYN-04` only. The dashboard also queues `SYN-02` at P1 for stale protection and missing network logging. Both findings have a specific next action.

## Run on a different snapshot

```sh
python3 endpoint_audit.py \
  --assets asset_export.csv \
  --observations telemetry_export.csv \
  --as-of 2042-04-18T12:00:00Z \
  --out-dir /tmp/endpoint-coverage-audit
```

Use UTF-8 CSV files with headers; column order is flexible.

- **Asset inventory:** `asset_id,hostname,asset_class,criticality`. Asset IDs are unique without regard to capitalization. Hostnames may be blank. Classes: `server`, `workstation`, `network_appliance`, `unknown`. Criticality: `high`, `medium`, `low`, `unknown`.
- **Observations:** `observation_id,control,asset_id,hostname,last_seen`. Observation IDs are unique and stable within each run. Set either or both identity fields when known. Timestamp syntax: `YYYY-MM-DDTHH:MM:SS[.ffffff]Z` or the same with an explicit `±HH:MM` offset. Blank, invalid, and future timestamps remain visible in the evidence ledger and never count as fresh.

| Control | Required for | Freshness window |
| --- | --- | ---: |
| `endpoint_protection` | Server, workstation | 2 days |
| `network_logging` | Server, network appliance | 1 day |
| `patch_inventory` | Server, workstation | 7 days |

These are example policies, not universal requirements. Review the policy against the asset inventory before using a rate or remediation queue.

## How the decision is made

1. **Resolve identity conservatively.** A unique inventory ID matches unless the provided hostname is malformed or does not resolve to that asset. A shared hostname can corroborate a unique ID if the ID is among its candidates, but cannot resolve a hostname-only observation. When no ID is supplied, accept only a unique full canonical hostname. Canonicalization ignores case and one trailing dot; it does not strip domain suffixes or infer IP, fuzzy, or alias matches. A resolved hostname cannot override an unknown or conflicting supplied ID.
2. **Check applicability.** A known out-of-scope class is `not_applicable`. Unknown classes remain `review` and are excluded from the rate denominator. Matched reports for a known out-of-scope class remain in the ledger.
3. **Check freshness.** The most recent verified, non-future report decides freshness. A report exactly at the freshness boundary counts as `covered`. Without verified fresh evidence, an identity dispute yields `review`; otherwise an older verified timestamp is `stale`, a match with no usable timestamp is `unknown`, and no attributable observation is `missing`. A separate disputed observation remains visible even when good evidence already proves coverage.
4. **Prioritize follow-up.** P1 is reserved for missing or stale evidence on high-criticality assets. P2 covers other high-criticality findings and missing/stale findings on medium or unclassified criticality. P3 covers the remaining actionable findings. The HTML queue sorts by priority, asset ID, and control.

## Outputs and limits

- **`index.html`:** Offline dashboard, per-control counts, prioritized queue, and observations requiring attention. The denominator is all assets of known classes where the control applies, including identity reviews on those assets.
- **`coverage.csv`:** Every asset/control pair, priority, newest usable timestamp, evidence IDs, decision, and next action. An evidence ID in this output identifies a related observation, not necessarily a verified match.
- **`evidence.csv`:** One row per input observation, match method, candidate asset IDs, timestamp disposition, and reasoning. CSV text that could begin a spreadsheet formula is prefixed with an apostrophe; HTML is escaped.

A verified timestamp proves reporting at a point in time, not that a control is effective, that patches are current, or that an endpoint remains online. Missing evidence may reflect incomplete exports, not missing software. The tool assumes trustworthy exports, stable inventory IDs, and current asset classifications. It cannot detect spoofed exports or reused IDs when all identifiers appear consistent. Treat custom reports as private: they repeat inventory identifiers and should not be published.
