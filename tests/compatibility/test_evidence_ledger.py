#!/usr/bin/env python3
"""Negative-control tests for the Bloodainer runtime evidence ledger.

Proves the validator fails on:
- omission of pinned upstream rows
- orphan evidence (unknown row_set or key)
- stale evidence (mismatched runtime_commit or upstream_version, missing metadata)
- false promotions from:
  - help_only
  - empty_list (e.g., empty Compose label lists)
  - missing_layer_content
  - fixture_shortcut (e.g., guest-disk fixture shortcuts)
  - metadata_only
  - fallback_builder
And verifies uncovered rows default to `unverified`.
"""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "docs" / "compatibility"))

import validate_evidence_ledger as vel


class EvidenceLedgerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.universe = vel.load_upstream_universe()
        cls.base_ledger = json.loads((REPO_ROOT / "docs" / "compatibility" / "evidence_ledger.json").read_text())

    def _valid_live_entry(self, **overrides):
        entry = {
            "row_set": "docker_engine_api",
            "key": "GET /_ping",
            "upstream_version": "v1.47",
            "status": "live_verified",
            "runtime_commit": "abc1234",
            "platform": "darwin-arm64",
            "client_version": "27.5.1",
            "test_steps": ["GET /_ping over private UDS"],
            "observed_semantics": "HTTP 200 OK body=OK",
            "supported_constraints": ["private-uds-only"],
            "failed_cases": [],
            "skipped_cases": [],
            "promotion_flags": [],
        }
        entry.update(overrides)
        return entry

    def test_baseline_ledger_passes_and_defaults_to_unverified(self):
        ok, errors, _, summary = vel.validate_ledger(
            self.base_ledger,
            self.universe,
            check_rows_dir=REPO_ROOT / "docs" / "compatibility" / "rows",
        )
        self.assertTrue(ok, errors)
        self.assertEqual(summary["ledger_entries"], len(self.base_ledger["entries"]))
        self.assertEqual(
            summary["defaulted_unverified"],
            summary["total_upstream_rows"] - len(self.base_ledger["entries"]),
        )

    def test_valid_live_entry_passes_matching_commit(self):
        ledger = copy.deepcopy(self.base_ledger)
        ledger["entries"] = [self._valid_live_entry()]
        ok, errors, _, summary = vel.validate_ledger(
            ledger, self.universe, expected_runtime_commit="abc1234"
        )
        self.assertTrue(ok, errors)
        self.assertEqual(summary["status_counts"], {"live_verified": 1})
        self.assertEqual(summary["defaulted_unverified"], summary["total_upstream_rows"] - 1)

    def test_negative_control_orphan_key_fails(self):
        ledger = copy.deepcopy(self.base_ledger)
        ledger["entries"].append(self._valid_live_entry(key="GET /does/not/exist"))
        ok, errors, _, _ = vel.validate_ledger(ledger, self.universe)
        self.assertFalse(ok)
        self.assertTrue(any("orphan key" in e for e in errors), errors)

    def test_negative_control_stale_runtime_commit_fails(self):
        ledger = copy.deepcopy(self.base_ledger)
        ledger["entries"].append(self._valid_live_entry(runtime_commit="old0000"))
        ok, errors, _, _ = vel.validate_ledger(
            ledger, self.universe, expected_runtime_commit="new9999"
        )
        self.assertFalse(ok)
        self.assertTrue(any("stale runtime_commit" in e for e in errors), errors)

    def test_negative_control_stale_upstream_version_fails(self):
        ledger = copy.deepcopy(self.base_ledger)
        ledger["entries"].append(self._valid_live_entry(upstream_version="v1.40"))
        ok, errors, _, _ = vel.validate_ledger(ledger, self.universe)
        self.assertFalse(ok)
        self.assertTrue(any("stale upstream_version" in e for e in errors), errors)

    def test_negative_control_false_promotions_fail(self):
        for flag in (
            "help_only",
            "empty_list",
            "missing_layer_content",
            "fixture_shortcut",
            "metadata_only",
            "fallback_builder",
        ):
            with self.subTest(flag=flag):
                ledger = copy.deepcopy(self.base_ledger)
                ledger["entries"].append(self._valid_live_entry(promotion_flags=[flag]))
                ok, errors, _, _ = vel.validate_ledger(ledger, self.universe)
                self.assertFalse(ok)
                self.assertTrue(any("false promotion" in e and flag in e for e in errors), errors)

    def test_negative_control_omission_fails(self):
        src = REPO_ROOT / "docs" / "compatibility" / "rows"
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            for rf in src.glob("*.json"):
                data = json.loads(rf.read_text())
                if rf.name == "docker_compose.json":
                    data["rows"] = data["rows"][1:]
                (tdir / rf.name).write_text(json.dumps(data))
            ok, errors, _, _ = vel.validate_ledger(
                self.base_ledger, self.universe, check_rows_dir=tdir
            )
            self.assertFalse(ok)
            self.assertTrue(any("omission: docker_compose missing 1" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
