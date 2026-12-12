import csv
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from endpoint_audit import (
    ASSET_FIELDS, OBS_FIELDS, audit, dashboard, load_csv, main, timestamp, write_csv,
)

AS_OF = timestamp("2042-04-18T12:00:00Z")
FRESH = "2042-04-18T11:00:00Z"
ROOT = Path(__file__).resolve().parent


def asset(asset_id="TEST-1", hostname="lab-node.example.invalid", asset_class="server", criticality="high"):
    return dict(zip(ASSET_FIELDS, (asset_id, hostname, asset_class, criticality)))


def observation(obs_id="TEST-OBS", control="endpoint_protection", asset_id="", hostname="", last_seen=FRESH):
    return dict(zip(OBS_FIELDS, (obs_id, control, asset_id, hostname, last_seen)))


def row_at(coverage, asset_id="TEST-1", control="endpoint_protection"):
    return next(r for r in coverage if r["asset_id"] == asset_id and r["control"] == control)


def read_generated(path):
    with path.open(newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


class IdentityTests(unittest.TestCase):
    def test_case_and_terminal_dot_then_boundary_inclusive(self):
        rows, ledger = audit([asset()], [observation(hostname="LAB-NODE.EXAMPLE.INVALID.",
                                                    last_seen="2042-04-16T14:00:00+02:00")], AS_OF)
        self.assertEqual(row_at(rows)["status"], "covered")
        self.assertEqual(row_at(rows)["last_seen"], "2042-04-16T12:00:00Z")
        self.assertEqual(ledger[0]["method"], "hostname")

    def test_never_matches_distinct_qualified_name_to_short_name(self):
        rows, ledger = audit([asset()], [observation(hostname="lab-node")], AS_OF)
        self.assertEqual(row_at(rows)["status"], "missing")
        self.assertEqual(ledger[0]["decision"], "unmatched")

    def test_conflicting_ids_never_count_as_covered(self):
        assets = [asset(), asset("TEST-2", "lab-other.example.invalid")]
        rows, ledger = audit(assets, [observation(asset_id="TEST-1", hostname="lab-other.example.invalid")], AS_OF)
        self.assertEqual(ledger[0]["candidate_ids"], "TEST-1;TEST-2")
        self.assertEqual([row_at(rows, uid)["status"] for uid in ("TEST-1", "TEST-2")], ["review", "review"])

    def test_unknown_supplied_id_is_not_papered_over_by_hostname(self):
        rows, ledger = audit([asset()], [observation(asset_id="RETIRED-1", hostname="lab-node.example.invalid")], AS_OF)
        self.assertEqual((row_at(rows)["status"], ledger[0]["decision"]), ("review", "review"))

    def test_valid_id_with_unrecognized_or_malformed_hostname_needs_review(self):
        for hostname in ("unmapped.example.invalid", "<bad>", "192.0.2.2"):
            with self.subTest(hostname=hostname):
                rows, ledger = audit([asset()], [observation(asset_id="test-1", hostname=hostname)], AS_OF)
                self.assertEqual((row_at(rows)["status"], ledger[0]["candidate_ids"]), ("review", "TEST-1"))

    def test_duplicate_hostname_not_credited_without_a_unique_id(self):
        assets = [asset(), asset("TEST-2")]
        observations = [
            observation("DUP-1", hostname="lab-node.example.invalid"),
            observation("ID-2", asset_id="test-2", hostname="lab-node.example.invalid"),
        ]
        rows, ledger = audit(assets, observations, AS_OF)
        self.assertEqual([row_at(rows, uid)["status"] for uid in ("TEST-1", "TEST-2")], ["review", "covered"])
        self.assertEqual(row_at(rows, "TEST-2")["evidence_ids"], "DUP-1;ID-2")
        self.assertEqual([(x["decision"], x["method"]) for x in ledger], [("review", ""), ("matched", "asset_id")])

    def test_duplicate_inventory_and_observation_ids_fail(self):
        with self.assertRaisesRegex(ValueError, "asset IDs"):
            audit([asset(), asset("test-1")], [], AS_OF)
        with self.assertRaisesRegex(ValueError, "observation IDs"):
            audit([asset()], [observation(), observation("test-obs")], AS_OF)


class StatusTests(unittest.TestCase):
    def test_latest_valid_before_snapshot_wins(self):
        observations = [observation(str(i), asset_id="TEST-1", last_seen=t) for i, t in enumerate((
            "2042-04-01T10:00:00Z", "2042-04-18T12:00:01Z", FRESH, "",
        ))]
        rows, ledger = audit([asset()], observations, AS_OF)
        self.assertEqual(row_at(rows)["last_seen"], FRESH)
        self.assertEqual([r["timestamp_state"] for r in ledger], ["valid", "future", "valid", "blank"])

    def test_stale_and_invalid_are_not_the_same(self):
        for value, state, status in (
            ("2042-04-16T11:59:59Z", "valid", "stale"),
            ("2042-04-18T12:00:00+00:75", "invalid", "unknown"),
            ("2042-04-18T12:00:00", "invalid", "unknown"),
            ("2042-04-18T12:00:01Z", "future", "unknown"),
            ("", "blank", "unknown"),
        ):
            with self.subTest(value=value):
                rows, ledger = audit([asset()], [observation(asset_id="TEST-1", last_seen=value)], AS_OF)
                self.assertEqual((row_at(rows)["status"], ledger[0]["timestamp_state"]), (status, state))
                self.assertEqual(row_at(rows)["priority"], "P1" if status == "stale" else "P2")

    def test_not_applicable_is_never_missing(self):
        rows, ledger = audit([asset(asset_class="workstation")], [observation(control="network_logging",
                            asset_id="TEST-1")], AS_OF)
        self.assertEqual((row_at(rows, control="network_logging")["status"], ledger[0]["decision"]),
                         ("not_applicable", "out_of_scope"))
        self.assertEqual(row_at(rows)["status"], "missing")

    def test_unknown_class_is_excluded_or_classification_can_mask_evidence(self):
        rows, ledger = audit([asset(asset_class="unknown")], [observation(asset_id="TEST-1")], AS_OF)
        self.assertEqual({r["status"] for r in rows}, {"review"})
        self.assertIn("<td>n/a</td>", dashboard(rows, ledger, AS_OF))

    def test_partial_or_wrong_schema_inputs_fail(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "bad.csv"
            path.write_text("asset_id,hostname,asset_class,criticality\nTEST-1,h,server\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "wrong number"):
                load_csv(path, ASSET_FIELDS)
            path.write_text("asset_id,hostname,hostname,criticality\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "expected columns"):
                load_csv(path, ASSET_FIELDS)

    def test_untrusted_csv_cells_and_html_text_escaped(self):
        _, ledger = audit([asset()], [observation(asset_id="=2+2", hostname="<x>")], AS_OF)
        with TemporaryDirectory() as directory:
            path = Path(directory) / "ledger.csv"
            write_csv(path, ledger, OBS_FIELDS)
            self.assertEqual(read_generated(path)[0]["asset_id"], "'=2+2")
        fake_row = dict(ledger[0], reason="<script>not markup</script>")
        self.assertIn("&lt;script&gt;", dashboard([], [fake_row], AS_OF))
        self.assertNotIn("<script>", dashboard([], [fake_row], AS_OF))

    def test_outputs_are_stable_with_shuffled_input(self):
        assets = load_csv(ROOT / "demo_assets.csv", ASSET_FIELDS)
        observations = load_csv(ROOT / "demo_observations.csv", OBS_FIELDS)
        self.assertEqual(audit(assets, observations, AS_OF), audit(assets[::-1], observations[::-1], AS_OF))


class CLITests(unittest.TestCase):
    def test_demo_cli_counts_html_and_shipped_sample_are_reproducible(self):
        with TemporaryDirectory() as directory:
            output = Path(directory) / "report"
            proc = subprocess.run([sys.executable, str(ROOT / "endpoint_audit.py"), "--demo",
                                   "--out-dir", str(output)], check=True, capture_output=True, text=True)
            self.assertIn("24 asset/control pairs and 18 observations", proc.stdout)
            self.assertEqual(Counter(r["status"] for r in read_generated(output / "coverage.csv")),
                             {"covered": 7, "review": 6, "not_applicable": 4, "missing": 3, "stale": 2, "unknown": 2})
            self.assertEqual(Counter(r["decision"] for r in read_generated(output / "evidence.csv")),
                             {"matched": 13, "review": 3, "out_of_scope": 1, "unmatched": 1})
            for name in ("index.html", "evidence.csv", "coverage.csv"):
                self.assertEqual((output / name).read_bytes(), (ROOT / name).read_bytes())
            self.assertIn("50.0%", (output / "index.html").read_text(encoding="utf-8"))

    def test_never_overwrites_existing_report(self):
        with TemporaryDirectory() as directory, redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            output = Path(directory)
            (output / "coverage.csv").write_text("previous run", encoding="utf-8")
            self.assertEqual(main(["--demo", "--out-dir", directory]), 2)
            self.assertEqual((output / "coverage.csv").read_text(encoding="utf-8"), "previous run")
            self.assertFalse((output / "evidence.csv").exists())


if __name__ == "__main__":
    unittest.main()
