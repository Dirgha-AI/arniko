#!/usr/bin/env python3
"""Replay the 400 W2 fixtures through the hardened adjudicator.

Requires the local R11 input layout (SANC-748 frame/packets/registry, the
pinned source cache, the arniko secrets rules and advisories DB) plus the
baseline decisions from SANC-912. Set R11_ROOT (default
~/.capy/work/r11-mech-gate) and optionally R11_BASELINE. Skips cleanly when
the inputs are not present, so it never fails on a machine without them.

The expected-change map below is the documentation the DoD asks for: every
case not listed must keep its exact baseline decision and rule id.
"""
import importlib.util
import json
import os
import sys
import tempfile
import unittest

CODE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.expanduser(os.environ.get("R11_ROOT", "~/.capy/work/r11-mech-gate"))
BASELINE = os.path.expanduser(
    os.environ.get("R11_BASELINE", os.path.join(ROOT, "SANC-912/phase1/r11-adjudication-decisions.jsonl"))
)
ADJ = os.path.join(CODE, "r11_mechanical_adjudicator.py")

INPUTS = [
    os.path.join(ROOT, "base/devcalib-frame/devcalib-repo-files.jsonl"),
    os.path.join(ROOT, "base/uncapped-calibration/packets/packets-uncapped-DEV.jsonl"),
    os.path.join(ROOT, "base/class-registry/class-registry-frozen-v1.json"),
    os.path.join(ROOT, "work/package/rules/secrets/arniko-secrets.yml"),
    os.path.join(ROOT, "work/arniko-advisories.sqlite"),
    os.path.join(ROOT, "work/src_cache"),
    BASELINE,
]

# case_id -> (baseline, hardened, why)
EXPECTED_CHANGES = {
    # The six hand-audited false T's (SANC-912 hand audit, audit n = 12, 13, 14, 15, 16, 18).
    "case-02747dacdae27c1f564a56dd": ("T", "UNDECIDABLE", "audit 12: synthetic sequential github token in a unit-test string"),
    "case-0c7d2c937b9fbd1ee4c6ab9f": ("T", "UNDECIDABLE", "audit 13: synthetic sequential stripe sample in a secretlint allow-list"),
    "case-17fc1cdeeaf26b4de884164a": ("T", "F", "audit 14: 'password = _couldNotImportPyMsgBox' is an import-fallback identifier"),
    "case-26daa2f0ae8dc48094d24905": ("T", "UNDECIDABLE", "audit 15: PEM block inside a frontend mock data file"),
    "case-29a291b77226fe6e97bf1723": ("T", "UNDECIDABLE", "audit 16: synthetic github token in a #[test]"),
    "case-3b553c0d686cfadd5c25b405": ("T", "F", "audit 18: published Azurite emulator connection string"),
    # Same low-entropy rule, same shape (canonical sequential ghp_ dummy token), not in the audit sample.
    "case-ec866a35c558fed6bbef0825": ("T", "UNDECIDABLE", "same sequential ghp_ dummy token, in a config-refusal test"),
    "case-7353c39fc08a7117440b0699": ("T", "UNDECIDABLE", "same sequential ghp_ dummy token, in publish-scrub vectors"),
    "case-43cc7f43a237088be133325e": ("T", "UNDECIDABLE", "same sequential ghp_ dummy token, named secret_canary"),
    # Repeated-character run (mostly one uppercase letter): not a live key.
    "case-b3089d3a0796117778f088a6": ("T", "UNDECIDABLE", "adyen rule matched a base64 fragment with a 9-char repeated run"),
}


def load_decisions(path):
    out = {}
    with open(path) as f:
        for line in f:
            row = json.loads(line)
            out[row["case_id"]] = row
    return out


@unittest.skipUnless(all(os.path.exists(p) for p in INPUTS), "R11 inputs or SANC-912 baseline not present")
class ReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, CODE)
        spec = importlib.util.spec_from_file_location("r11adj_replay", ADJ)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        cls.tmp = tempfile.mkdtemp(prefix="r11-replay-")
        cls.mod = m
        m.main([
            "--out", cls.tmp,
            "--frame", os.path.join(ROOT, "base/devcalib-frame/devcalib-repo-files.jsonl"),
            "--packet", os.path.join(ROOT, "base/uncapped-calibration/packets/packets-uncapped-DEV.jsonl"),
            "--packet", os.path.join(ROOT, "base/uncapped-calibration/packets/packets-uncapped-CALIB.jsonl"),
            "--registry", os.path.join(ROOT, "base/class-registry/class-registry-frozen-v1.json"),
            "--secrets-pack", os.path.join(ROOT, "work/package/rules/secrets/arniko-secrets.yml"),
            "--advisory-db", os.path.join(ROOT, "work/arniko-advisories.sqlite"),
            "--src-cache", os.path.join(ROOT, "work/src_cache"),
        ])
        cls.hardened = load_decisions(os.path.join(cls.tmp, "r11-adjudication-decisions.jsonl"))
        cls.baseline = load_decisions(BASELINE)

    def test_all_400_cases_present(self):
        self.assertEqual(len(self.baseline), 400)
        self.assertEqual(len(self.hardened), 400)
        self.assertEqual(set(self.baseline), set(self.hardened))

    def test_known_false_t_flip(self):
        for case_id, (_before, after, why) in EXPECTED_CHANGES.items():
            with self.subTest(case_id=case_id):
                self.assertEqual(self.hardened[case_id]["decision"], after, why)

    def test_no_other_decided_case_changed(self):
        changed = {
            c for c in self.baseline
            if (self.baseline[c]["decision"], self.baseline[c]["rule_id"])
            != (self.hardened[c]["decision"], self.hardened[c]["rule_id"])
        }
        self.assertEqual(changed, set(EXPECTED_CHANGES))

    def test_every_surviving_t_is_rule_matched_wording(self):
        for row in self.hardened.values():
            if row["decision"] == "T":
                self.assertEqual(row["wording"], "rule-matched in the cited source")
                self.assertNotIn("confirmed live credential", row["wording"])

    def test_every_undecidable_is_not_powered_and_routed(self):
        powered = {"T", "F"}
        for row in self.hardened.values():
            if row["decision"] in powered:
                self.assertEqual(row["status"], "DECIDED")
                self.assertIsNone(row["route"])
            else:
                self.assertEqual(row["status"], "NOT_POWERED")
                self.assertIn(row["route"], ("prove", "human_triage"))


if __name__ == "__main__":
    unittest.main()
