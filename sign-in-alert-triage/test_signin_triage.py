import contextlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from signin_triage import correlate, main, read_input, validate


HERE = Path(__file__).resolve().parent


def row(event_id="x", stamp="09:00:00", outcome="failure", ip="192.0.2.1", account="acct-a"):
    return {
        "event_id": event_id, "timestamp": f"2026-01-02T{stamp}Z",
        "account": account, "source_ip": ip, "outcome": outcome,
    }


def run_rule(*rows, threshold=3, window=300):
    return correlate(list(map(validate, rows)), threshold, window)


class SignInTriageTests(unittest.TestCase):
    def test_window_inclusive_and_outside_by_one_second(self):
        result = run_rule(row("1", "08:58:59"), row("2", "08:59:00"),
                          row("3", "09:00:00"), row("4", "09:04:00", "success"),
                          threshold=2)
        self.assertEqual([e["event_id"] for e in result["alerts"][0]["timeline"]], ["2", "3", "4"])
        self.assertEqual([e["event_id"] for e in result["unmatched_failures"]], ["1"])

    def test_success_at_same_timestamp_is_not_later(self):
        result = run_rule(row("1"), row("2", outcome="success"), threshold=1)
        self.assertEqual(result["alerts"], [])
        self.assertEqual(len(result["unmatched_failures"]), 1)
        self.assertEqual(len(result["successes_without_alert"]), 1)

    def test_subthreshold_success_resets_correlation(self):
        result = run_rule(row("1"), row("2", "09:00:10", "success"),
                          row("3", "09:00:20"), row("4", "09:00:30", "success"), threshold=2)
        self.assertEqual(result["alerts"], [])
        self.assertEqual(len(result["unmatched_failures"]), 2)

    def test_distinct_groups_do_not_merge(self):
        result = run_rule(row("1"), row("2", account="acct-b"),
                          row("3", ip="192.0.2.3"), row("4", "09:01:00", "success"))
        self.assertEqual(result["alerts"], [])
        self.assertEqual(len(result["unmatched_failures"]), 3)

    def test_duplicate_does_not_make_threshold_and_conflicts_quarantine(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "input.jsonl"
            path.write_text("\n".join(map(json.dumps, [
                row("1"), row("1"), row("2"), row("2", "09:00:10"),
                row("3", "09:00:30", "success"), row("2", "09:00:10"),
            ])), encoding="utf-8")
            events, quality = read_input(path, "jsonl")
        self.assertEqual(quality["duplicate_rows"], 1)
        self.assertEqual(quality["conflicting_event_ids"], ["2"])
        self.assertEqual([issue["line"] for issue in quality["issues"]], [4, 6])
        self.assertEqual(correlate(events, 2, 300)["alerts"], [])

    def test_malformed_records_are_reported_without_losing_valid_data(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "input.jsonl"
            entries = [
                "{",
                json.dumps([]),
                json.dumps({**row("1"), "timestamp": "2026-01-02T09:00:00"}),
                json.dumps(row("2", ip="not-an-ip")),
                json.dumps(row("3", outcome="unknown")),
                json.dumps(row("4")),
            ]
            path.write_text("\n".join(entries), encoding="utf-8")
            events, quality = read_input(path, "jsonl")
        self.assertEqual([issue["line"] for issue in quality["issues"]], [1, 2, 3, 4, 5])
        self.assertEqual([event.event_id for event in events], ["4"])

    def test_utc_and_ipv6_normalize(self):
        result = run_rule({
            **row("1", ip="2001:0db8::0001"), "timestamp": "2026-01-02T12:00:00+03:00",
        }, row("2", "09:01:00", "success", ip="2001:db8::1"), threshold=1)
        self.assertEqual(result["alerts"][0]["timeline"][0]["timestamp"], "2026-01-02T09:00:00Z")

    def test_csv_and_jsonl_match_sample_report(self):
        expected = json.loads((HERE / "sample_report.json").read_text(encoding="utf-8"))
        for suffix in ("jsonl", "csv"):
            with self.subTest(suffix=suffix), contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main([str(HERE / f"sample_signins.{suffix}")]), 0)
                report = json.loads(output.getvalue())
                if suffix == "csv":
                    issue = report["quality"]["issues"][0]
                    self.assertEqual(issue["line"], 11)  # CSV header is on line 1.
                    issue["line"] -= 1
                self.assertEqual(report, expected)
        self.assertEqual(len(expected["alerts"]), 1)
        self.assertEqual(len(expected["unmatched_failures"]), 2)
        self.assertEqual(len(expected["successes_without_alert"]), 2)

    def test_invalid_csv_header_is_fatal(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "input.csv"
            path.write_text("event_id,timestamp\n1,invalid\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "CSV header"):
                read_input(path, "csv")


if __name__ == "__main__":
    unittest.main()
