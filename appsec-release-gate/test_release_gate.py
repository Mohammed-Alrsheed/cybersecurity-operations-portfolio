"""End-to-end offline CLI tests using fresh input files."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.policy = self.load("policy")
        self.release = self.load("release")
        self.exceptions = self.load("exceptions")

    @staticmethod
    def load(kind):
        return json.loads((ROOT / f"sample-{kind}.json").read_text(encoding="utf-8"))

    def run_gate(self, as_of="2026-01-15", raw_release=None):
        for kind, value in (("policy", self.policy), ("release", self.release),
                            ("exceptions", self.exceptions)):
            source = raw_release if kind == "release" and raw_release is not None else json.dumps(value)
            (self.root / f"{kind}.json").write_text(source, encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(ROOT / "release_gate.py"), "--policy", "policy.json",
             "--release", "release.json", "--exceptions", "exceptions.json", "--as-of", as_of],
            cwd=self.root, capture_output=True, text=True, check=False,
        )

    def assert_decision(self, result, code, word):
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertIn(f"Decision: {word}", result.stdout)

    def assert_invalid(self, result, detail):
        self.assertEqual(result.returncode, 3)
        self.assertEqual(result.stdout, "")
        self.assertIn("INPUT ERROR:", result.stderr)
        self.assertIn(detail, result.stderr)

    def test_sample_deterministic_review(self):
        result = self.run_gate()
        self.assert_decision(result, 1, "REVIEW")
        self.assertIn("exception accepted: SYN-APP-01", result.stdout)
        self.assertEqual(result.stdout, (ROOT / "demo-output.txt").read_text(encoding="utf-8"))
        self.release["findings"].reverse()
        self.release["evidence"].reverse()
        self.assertEqual(result.stdout, self.run_gate().stdout)

    def test_zero_findings_with_required_evidence_passes(self):
        self.release["findings"] = []
        self.assert_decision(self.run_gate(), 0, "PASS")

    def test_zero_findings_without_required_evidence_blocks(self):
        self.release["findings"] = []
        self.release["evidence"] = []
        result = self.run_gate()
        self.assert_decision(result, 2, "BLOCK")
        self.assertIn("missing evidence: 2", result.stdout)

    def test_wrong_service_cannot_apply_exception(self):
        self.exceptions[0]["service"] = "paper-mill"
        result = self.run_gate()
        self.assert_decision(result, 2, "BLOCK")
        self.assertIn("BLOCK   finding SYN-F-01", result.stdout)

    def test_wrong_finding_cannot_apply_exception(self):
        self.exceptions[0]["finding_id"] = "SYN-F-09"
        self.assert_decision(self.run_gate(), 2, "BLOCK")

    def test_approval_day_inclusive_expiry_day_exclusive(self):
        self.assert_decision(self.run_gate("2026-01-01"), 1, "REVIEW")
        future = self.run_gate("2025-12-31")
        self.assert_decision(future, 2, "BLOCK")
        self.assertIn("approval not yet effective", future.stdout)
        expired = self.run_gate("2026-02-01")
        self.assert_decision(expired, 2, "BLOCK")
        self.assertIn("exception ignored: expired", expired.stdout)

    def test_nonwaivable_critical_finding_blocks(self):
        self.release["findings"][0]["severity"] = "critical"
        result = self.run_gate()
        self.assert_decision(result, 2, "BLOCK")
        self.assertIn("severity not waivable", result.stdout)

    def test_blank_approval_reference_is_input_error(self):
        self.exceptions[0]["approval_ref"] = ""
        self.assert_invalid(self.run_gate(), "exception.approval_ref")

    def test_duplicate_exception_scope_is_input_error(self):
        self.exceptions.append(dict(self.exceptions[0]))
        self.assert_invalid(self.run_gate(), "exceptions: duplicate identifier")

    def test_duplicate_finding_id_is_input_error(self):
        self.release["findings"].append(dict(self.release["findings"][0]))
        self.assert_invalid(self.run_gate(), "release.findings: duplicate identifier")

    def test_finding_needs_release_evidence_reference(self):
        self.release["findings"][0]["evidence_type"] = "unattached-review"
        self.assert_invalid(self.run_gate(), "does not reference release evidence")

    def test_invalid_date_is_input_error(self):
        self.assert_invalid(self.run_gate("2026-02-30"), "--as-of: invalid date")

    def test_malformed_json_does_not_yield_decision(self):
        self.assert_invalid(self.run_gate(raw_release='{"service":'), "release.json")

    def test_duplicate_json_key_does_not_yield_decision(self):
        self.assert_invalid(self.run_gate(raw_release='{"service": "one", "service": "two"}'),
                            "duplicate JSON key: service")

    def test_policy_cannot_waive_review_finding(self):
        self.policy["waivable_severities"] = ["medium"]
        self.assert_invalid(self.run_gate(), "only BLOCK severities")


if __name__ == "__main__":
    unittest.main()
