#!/usr/bin/env python3
"""Tests for the R11 mechanical adjudicator and its NOT_POWERED contract.

Every value here is synthetic or a published documentation placeholder; no
fixture secret is embedded. Run from the repository root with:

  python3 -m unittest discover -s tools/r11-adjudicator/tests -t tools/r11-adjudicator
"""
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest

import r11_mechanical_adjudicator as adj

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO = os.path.join(os.path.dirname(HERE), "fixtures", "demo")
SECRETS_PACK = os.path.join(adj.REPO_ROOT, "rules", "secrets", "arniko-secrets.yml")


def demo_args(out, *extra):
    return [
        "--out", out,
        "--frame", os.path.join(DEMO, "frame.jsonl"),
        "--packet", os.path.join(DEMO, "packets.jsonl"),
        "--registry", os.path.join(DEMO, "registry.json"),
        "--secrets-pack", SECRETS_PACK,
        "--src-cache", os.path.join(DEMO, "src_cache"),
        *extra,
    ]


def read_jsonl(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def read_summary(out):
    with open(os.path.join(out, "r11-coverage-table.json")) as f:
        return json.load(f)["summary"]


class DemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="r11-demo-")
        cls.prove = os.path.join(cls.tmp, "prove.jsonl")
        assert adj.main(demo_args(cls.tmp, "--prove", cls.prove)) == 0
        cls.rows = {r["case_id"]: r for r in read_jsonl(os.path.join(cls.tmp, "r11-adjudication-decisions.jsonl"))}

    def test_every_case_is_emitted_once(self):
        self.assertEqual(len(self.rows), 7)

    def test_decisions(self):
        expected = {
            "case-demo-0001": "T",  # high-entropy github-shaped token, not a placeholder
            "case-demo-0002": "UNDECIDABLE",  # sequential token, pre-filter demotes
            "case-demo-0003": "F",  # Dockerfile's last USER is 10001
            "case-demo-0004": "T",  # no HEALTHCHECK
            "case-demo-0005": "T",  # mutable action tag, not a 40-hex pin
            "case-demo-0006": "UNDECIDABLE",  # C-family SAST is not mechanical
            "case-demo-0007": "UNDECIDABLE",  # telemetry claim, no source context
        }
        self.assertEqual({k: r["decision"] for k, r in self.rows.items()}, expected)

    def test_undecidable_is_not_powered_and_routed(self):
        self.assertEqual(self.rows["case-demo-0002"]["status"], "NOT_POWERED")
        self.assertEqual(self.rows["case-demo-0002"]["route"], "prove")
        self.assertEqual(self.rows["case-demo-0006"]["route"], "prove")
        self.assertEqual(self.rows["case-demo-0007"]["route"], "human_triage")
        for r in self.rows.values():
            if r["decision"] in ("T", "F"):
                self.assertEqual(r["status"], "DECIDED")
                self.assertIsNone(r["route"])

    def test_summary_counts(self):
        s = read_summary(self.tmp)
        self.assertEqual(s["fixture_packets"], 7)
        self.assertEqual(s["decided"], 4)
        self.assertEqual(s["not_powered"], 3)
        self.assertEqual(s["T"], 3)
        self.assertEqual(s["F"], 1)
        self.assertEqual(s["not_powered_routes"], {"prove": 2, "human_triage": 1})
        self.assertEqual(s["wording_rule"]["never"], "confirmed live credential")

    def test_prove_queue_holds_only_prove_routed_cases(self):
        self.assertEqual({r["case_id"] for r in read_jsonl(self.prove)}, {"case-demo-0002", "case-demo-0006"})

    def test_triage_queue_holds_the_sourceless_case(self):
        triage = read_jsonl(os.path.join(self.tmp, "r11-triage-queue.jsonl"))
        self.assertEqual([r["case_id"] for r in triage], ["case-demo-0007"])

    def test_per_class_status(self):
        with open(os.path.join(self.tmp, "r11-coverage-table.json")) as f:
            per_class = json.load(f)["per_class"]
        self.assertEqual(per_class["secrets.github"]["status"], "POWERED")
        self.assertEqual(per_class["sast.command-injection"]["status"], "NOT_POWERED")
        self.assertEqual(per_class["UNREGISTERED:agentic-telemetry"]["status"], "NOT_POWERED")
        self.assertEqual(per_class["iac.general_security"]["status"], "POWERED")

    def test_run_is_deterministic(self):
        second = tempfile.mkdtemp(prefix="r11-demo-second-")
        self.assertEqual(adj.main(demo_args(second)), 0)
        for name in ("r11-adjudication-decisions.jsonl", "r11-coverage-table.json"):
            with open(os.path.join(self.tmp, name), "rb") as a, open(os.path.join(second, name), "rb") as b:
                self.assertEqual(a.read(), b.read(), name)


class RefusalTests(unittest.TestCase):
    def test_missing_input_is_a_named_refusal(self):
        out = tempfile.mkdtemp(prefix="r11-refuse-")
        code = adj.main([
            "--out", os.path.join(out, "never"),
            "--frame", os.path.join(out, "absent-frame.jsonl"),
            "--packet", os.path.join(DEMO, "packets.jsonl"),
            "--registry", os.path.join(DEMO, "registry.json"),
            "--secrets-pack", SECRETS_PACK,
            "--src-cache", os.path.join(DEMO, "src_cache"),
        ])
        self.assertEqual(code, 2)
        self.assertFalse(os.path.exists(os.path.join(out, "never")))

    def test_missing_advisory_db_is_a_refusal_not_an_empty_database(self):
        out = tempfile.mkdtemp(prefix="r11-nodb-")
        absent = os.path.join(out, "absent.sqlite")
        self.assertEqual(adj.main([
            "--out", out,
            "--frame", os.path.join(DEMO, "frame.jsonl"),
            "--packet", os.path.join(DEMO, "packets.jsonl"),
            "--registry", os.path.join(DEMO, "registry.json"),
            "--secrets-pack", SECRETS_PACK,
            "--advisory-db", absent,
            "--src-cache", os.path.join(DEMO, "src_cache"),
        ]), 0)
        # sqlite3.connect would have created the file; a read-only open does not.
        self.assertFalse(os.path.exists(absent))


class ScaTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(DEMO, "advisory.json")) as f:
            self.demo = json.load(f)
        self.tmp = tempfile.mkdtemp(prefix="r11-sca-")
        self.db = os.path.join(self.tmp, "advisories.sqlite")
        conn = sqlite3.connect(self.db)
        conn.executescript(
            "create table advisory (id text, aliases text);"
            "create table affected (advisory_id text, ecosystem text, name_norm text, ranges text, versions text);"
        )
        a = self.demo["advisory"]
        b = self.demo["affected"]
        conn.execute("insert into advisory values (?, ?)", (a["id"], json.dumps(a["aliases"])))
        conn.execute(
            "insert into affected values (?, ?, ?, ?, ?)",
            (a["id"], b["ecosystem"], b["name_norm"], json.dumps(b["ranges"]), None),
        )
        conn.commit()
        conn.close()
        self.packet = os.path.join(self.tmp, "packets.jsonl")
        with open(self.packet, "w") as f:
            f.write(json.dumps(self.demo["packet"]) + "\n")
        pkt = self.demo["packet"]
        url = f"https://raw.githubusercontent.com/demo/example/0123456789abcdef0123456789abcdef01234567/{pkt['locator']['path']}"
        cache = os.path.join(self.tmp, "src_cache")
        os.makedirs(cache)
        with open(os.path.join(cache, hashlib.sha1(url.encode()).hexdigest() + ".bin"), "w") as f:
            f.write(self.demo["manifest"])

    def run_packet(self, db=None):
        out = os.path.join(self.tmp, "out")
        self.assertEqual(adj.main([
            "--out", out,
            "--frame", os.path.join(DEMO, "frame.jsonl"),
            "--packet", self.packet,
            "--registry", os.path.join(DEMO, "registry.json"),
            "--secrets-pack", SECRETS_PACK,
            "--advisory-db", db or self.db,
            "--src-cache", os.path.join(self.tmp, "src_cache"),
        ]), 0)
        return read_jsonl(os.path.join(out, "r11-adjudication-decisions.jsonl"))[0]

    def test_shipped_advisory_range_decides_the_case(self):
        row = self.run_packet()
        self.assertEqual(row["decision"], "T")
        self.assertEqual(row["rule_id"], "r11.sca.range")
        self.assertEqual(row["class_id"], "sca.npm")

    def test_no_advisory_db_routes_sca_to_not_powered(self):
        row = self.run_packet(db=os.path.join(self.tmp, "absent.sqlite"))
        self.assertEqual(row["decision"], "UNDECIDABLE")
        self.assertEqual(row["rule_id"], "r11.sca.nodb")
        self.assertEqual(row["status"], "NOT_POWERED")
        self.assertEqual(row["route"], "prove")

    def test_eval_ranges_answers_t_f_and_cannot_decide(self):
        rng = json.dumps([{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.12"}]}])
        self.assertEqual(adj.eval_ranges("4.17.11", rng), "T")
        self.assertEqual(adj.eval_ranges("4.17.12", rng), "F")
        # A GIT (commit-range) entry is skipped, so it decides nothing; an
        # advisory with no usable range at all is None and stays NOT_POWERED.
        self.assertEqual(adj.eval_ranges("1.0.0", json.dumps([{"type": "GIT", "events": []}])), "F")
        self.assertIsNone(adj.eval_ranges("1.0.0", json.dumps([])))


class SecretWordingTests(unittest.TestCase):
    # Assembled at runtime so no added line in the diff is secret-shaped.
    TOKEN = "ghp_" + "8Qd2mZx7Kp4Wn1Rt6Yv3Lb9Hs5Jc0Fg2Da7Ue4"

    def packet(self, line):
        return {"claim_id": "arniko.secret.github-token", "locator": {"path": "src/app.py", "line": line}}

    def test_a_t_detail_carries_a_digest_not_the_value(self):
        rule = {"id": "arniko.secret.github-token", "regex": r"ghp_[A-Za-z0-9]+"}
        dec, rule_id, detail = adj.adjudicate_secret(rule, self.packet(1), 'token = "' + self.TOKEN + '"\n')
        self.assertEqual(dec, "T")
        self.assertIn("sha256:", detail)
        self.assertNotIn(self.TOKEN, detail)
        self.assertNotIn(self.TOKEN[:12], detail)

    def test_a_placeholder_detail_carries_a_digest_not_the_marker(self):
        rule = {"id": "arniko.secret.stripe-secret-key", "regex": r"sk_live_[a-z]+"}
        dec, rule_id, detail = adj.adjudicate_secret(rule, self.packet(1), 'key = "sk_live_xxxxxxxxxxxxxxxx"\n')
        self.assertEqual(dec, "F")
        self.assertEqual(rule_id, "r11.prefilter.placeholder")
        self.assertIn("sha256:", detail)
        self.assertNotIn("xxxx", detail)


class VersionCompareTests(unittest.TestCase):
    def test_ordering(self):
        self.assertEqual(adj.vcmp("1.2.3", "1.2.4"), -1)
        self.assertEqual(adj.vcmp("1.2.3", "1.2.3"), 0)
        self.assertEqual(adj.vcmp("2.0.0", "1.9.9"), 1)
        self.assertEqual(adj.vcmp("1.0.0", "1.0.0-rc1"), 1)
        self.assertEqual(adj.vcmp("v1.0", "1.0.0"), 0)


if __name__ == "__main__":
    unittest.main()
