import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from email_header_triage import InvalidInput, analyze_batch


HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "email_header_triage.py"


def sample():
    return json.loads((HERE / "sample_cases.json").read_text(encoding="utf-8"))


class TriageTests(unittest.TestCase):
    def test_sample_dispositions_and_reasons(self):
        result = analyze_batch(sample())
        self.assertEqual(
            [(row["disposition"], row["reason"]) for row in result],
            [
                ("low_signal", "no_elevated_signal_in_checked_metadata"),
                ("escalate", "trusted_dmarc_fail"),
                ("needs_review", "no_trusted_gateway_verdict"),
                ("needs_review", "different_reply_to_domain"),
                ("needs_review", "trusted_dmarc_inconclusive"),
                ("needs_review", "dmarc_pass_without_observed_spf_or_dkim_pass"),
            ],
        )
        self.assertTrue(all(row["analyst_pivot"] and row["recommended_next_step"] for row in result))

    def test_untrusted_claim_cannot_change_disposition(self):
        for row in sample():
            original = analyze_batch([row])[0]
            for claim in ("pass", "fail", "none", "unknown", None):
                with self.subTest(case=row["id"], claim=claim):
                    changed = analyze_batch([dict(row, sender_claim=claim)])[0]
                    self.assertEqual(changed["evidence"].pop("sender_claim"), claim)
                    expected = copy.deepcopy(original)
                    expected["evidence"].pop("sender_claim")
                    self.assertEqual(changed, expected)
                    self.assertFalse(changed["evidence"]["sender_claim_used"])

    def test_normalization_and_absent_reply_to_are_low_signal(self):
        first = sample()[0]
        same = analyze_batch([first])[0]
        self.assertEqual(same["evidence"]["reply_to_check"], "same_domain")
        self.assertEqual(same["evidence"]["reply_to_domain"], "notifications.example")
        absent = analyze_batch([dict(first, reply_to_domain=None)])[0]
        self.assertEqual(absent["disposition"], "low_signal")
        self.assertEqual(absent["evidence"]["reply_to_check"], "not_present")

    def test_exact_domain_comparison_does_not_assume_subdomain_relationship(self):
        row = dict(sample()[0], reply_to_domain="help.notifications.example")
        result = analyze_batch([row])[0]
        self.assertEqual(result["disposition"], "needs_review")

    def test_trusted_fail_takes_precedence_but_keeps_reply_evidence(self):
        row = dict(sample()[1], reply_to_domain="replies.example")
        result = analyze_batch([row])[0]
        self.assertEqual(result["reason"], "trusted_dmarc_fail")
        self.assertEqual(result["evidence"]["reply_to_check"], "different_domain")

    def test_rejects_invalid_schema(self):
        first = sample()[0]
        for bad in (
            {}, [], [False], [dict(first, unexpected=True)], [dict(first, id="")],
            [dict(first, from_domain="example")], [dict(first, from_domain="test.invalid")],
            [dict(first, reply_to_domain="https://replies.example")],
            [dict(first, trusted_gateway={"dmarc": "pass"})],
            [dict(first, trusted_gateway={"spf": [], "dkim": "pass", "dmarc": "pass"})],
            [dict(first, sender_claim=False)], [first, first],
        ):
            with self.subTest(case=bad):
                with self.assertRaises(InvalidInput):
                    analyze_batch(bad)

    def invoke(self, contents):
        with tempfile.TemporaryDirectory() as directory:
            case_file = Path(directory) / "cases.json"
            case_file.write_text(contents, encoding="utf-8")
            return subprocess.run(
                [sys.executable, "-B", str(SCRIPT), str(case_file)],
                capture_output=True, text=True, check=False,
            )

    def test_cli_matches_checked_in_output(self):
        completed = self.invoke((HERE / "sample_cases.json").read_text(encoding="utf-8"))
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stderr, "")
        self.assertEqual(completed.stdout, (HERE / "sample_output.json").read_text(encoding="utf-8"))

    def test_cli_rejects_malformed_json_and_duplicate_keys(self):
        for contents, error in (("[{", "Expecting"), ('[{"id":"case-a","id":"case-b"}]', "duplicate JSON key")):
            with self.subTest(contents=contents):
                completed = self.invoke(contents)
                self.assertEqual(completed.returncode, 2)
                self.assertEqual(completed.stdout, "")
                self.assertIn(error, completed.stderr)

    def test_cli_does_not_emit_partial_output_for_invalid_batch(self):
        completed = self.invoke(json.dumps([sample()[0], {}]))
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stdout, "")
        self.assertIn("case 2:", completed.stderr)


if __name__ == "__main__":
    unittest.main()
