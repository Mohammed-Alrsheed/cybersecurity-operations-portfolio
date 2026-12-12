import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


HERE = Path(__file__).resolve().parent


class AccessReviewCLI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        for kind in ("identities", "grants", "exceptions"):
            name = f"demo_{kind}.csv"
            (self.work / name).write_bytes((HERE / name).read_bytes())

    def run_cli(self, *extra, as_of="2026-12-12"):
        return subprocess.run(
            [sys.executable, str(HERE / "access_review.py"),
             "--identities", "demo_identities.csv", "--grants", "demo_grants.csv",
             "--exceptions", "demo_exceptions.csv", "--as-of", as_of, *extra],
            cwd=self.work, capture_output=True, text=True, check=False,
        )

    def append(self, kind, row):
        with (self.work / f"demo_{kind}.csv").open("a", newline="", encoding="utf-8") as stream:
            csv.writer(stream).writerow(row)

    def report(self, *extra, **kwargs):
        result = self.run_cli(*extra, **kwargs)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def reject(self, message, **kwargs):
        result = self.run_cli(**kwargs)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn(message, result.stderr)

    def test_demo_matches_sample_and_prioritizes_critical(self):
        report = self.report()
        self.assertEqual(report, json.loads((HERE / "sample_report.json").read_text(encoding="utf-8")))
        self.assertEqual(report["summary"], {"grants_reviewed": 7, "open_findings": 9, "deferred_findings": 1})
        flame = report["findings"][0]
        self.assertEqual(flame["account_id"], "fic-flint")
        self.assertEqual(flame["evidence"], {"identity_status": "departed", "privileged": True})
        ghost = next(f for f in report["findings"] if f["finding"] == "unknown_account")
        self.assertIsNone(ghost["evidence"]["identity_status"])
        self.assertEqual(len(report["unmatched_exceptions"]), 1)

    def test_exact_grant_scope_and_expiry_boundary(self):
        today = self.report()
        river = {f["service"]: f for f in today["findings"] if f["account_id"] == "fic-river"}
        self.assertEqual(river["fictional-drift-catalog"]["state"], "deferred")
        self.assertNotIn("exception", river["fictional-moon-archive"])
        tomorrow = self.report(as_of="2026-12-13")
        expired = next(f for f in tomorrow["findings"] if f.get("exception", {}).get("approval_ref") == "FICTIONAL-AR-103")
        self.assertEqual(expired["exception"]["state"], "expired")
        self.assertEqual(expired["state"], "open")

    def test_review_exact_threshold_and_never_reviewed(self):
        self.append("grants", ["fic-cedar", "fictional-moon-archive", "auditor", "false", "fic-iris", "2026-09-13"])
        report = self.report()
        stale = next(f for f in report["findings"] if f["role"] == "auditor")
        self.assertEqual(stale["evidence"]["age_days"], 90)
        self.assertFalse(any(f["role"] == "auditor" for f in self.report("--stale-days", "91")["findings"]))
        never = next(f for f in report["findings"] if f["account_id"] == "fic-wren" and f["finding"] == "stale_review")
        self.assertIsNone(never["evidence"]["last_verified"])

    def test_duplicate_identity_rejected(self):
        self.append("identities", ["fic-cedar", "disabled"])
        self.reject("duplicate record key")

    def test_duplicate_grant_rejected(self):
        self.append("grants", ["fic-cedar", "fictional-moon-archive", "reader", "true", "fic-iris", "2026-11-12"])
        self.reject("duplicate record key")

    def test_duplicate_exception_rejected(self):
        self.append("exceptions", ["fic-river", "fictional-drift-catalog", "reader", "stale_review", "2026-12-31", "FICTIONAL-AR-999"])
        self.reject("duplicate record key")

    def test_exception_cannot_hide_critical_finding(self):
        self.append("exceptions", ["fic-flint", "fictional-moon-archive", "admin",
                                  "inactive_privilege", "2026-12-31", "FICTIONAL-AR-999"])
        self.reject("only stale_review exceptions are supported")

    def test_dangling_exception_rejected(self):
        self.append("exceptions", ["fic-wren", "fictional-moon-archive", "reader",
                                  "stale_review", "2026-12-31", "FICTIONAL-AR-999"])
        self.reject("exception points to an absent grant")

    def test_malformed_csv_rejected(self):
        self.append("grants", ["fic-cedar", "fictional-moon-archive", "editor"])
        self.reject("unexpected field count")

    def test_bad_privileged_flag_rejected(self):
        self.append("grants", ["fic-cedar", "fictional-moon-archive", "editor", "yes", "fic-iris", "2026-11-12"])
        self.reject("privileged must be true or false")

    def test_future_verification_rejected(self):
        self.append("grants", ["fic-cedar", "fictional-moon-archive", "editor", "true", "fic-iris", "2026-12-13"])
        self.reject("last_verified cannot be after --as-of")

    def test_bad_snapshot_date_rejected(self):
        self.reject("expected a date in YYYY-MM-DD format", as_of="20261212")


if __name__ == "__main__":
    unittest.main()
