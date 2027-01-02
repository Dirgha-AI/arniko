#!/usr/bin/env python3
"""Unit tests for the R11 credential pre-filter.

Every value here is synthetic or a published documentation placeholder; no
fixture secret is embedded. Run from the repository root with:

  python3 -m unittest discover -s tools/r11-adjudicator/tests -t tools/r11-adjudicator
"""
import unittest

import r11_credential_prefilter as pf

# Published emulator/sample material (not credentials).
AZURITE_CONN = (
    "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;"
    "AccountKey=<azurite-sample-key>;BlobEndpoint=http://azurite:10000/devstoreaccount1;"
)
# Assembled at runtime so no added line in the diff is secret-shaped.
AWS_EXAMPLE_KEY = "AKIA" + "IOSFODNN7EXAMPLE"

# Synthetic sequential tokens of the kind used in unit-test strings.
SEQ_ALPHABET = "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz"
SEQ_MIXED = "ghp_" + "1234567890abcdefghij1234567890abcdef"
SEQ_STRIPE = "rk_live_" + "abcdefghijklmnopqrstuvwxyz"

# A fixed pseudo-random token (no ascending run, high entropy) as a negative control.
RANDOM_TOKEN = "ghp_" + "8Qd2mZx7Kp4Wn1Rt6Yv3Lb9Hs5Jc0Fg2Da7Ue4"

PEM_SNIPPET = (
    "-----BEGIN " + "PRIVATE KEY-----\n"
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDZ"
)


def verdict(match_text, line="", path="", window=""):
    hit = pf.prefilter_credential(match_text, line, path, window)
    return hit["verdict"] if hit else None


class KnownSampleTests(unittest.TestCase):
    def test_azurite_emulator_account(self):
        hit = pf.prefilter_credential(AZURITE_CONN, "AZURE_STORAGE_CONNECTION_STRING: ...", "docker-compose.yml")
        self.assertEqual(hit["verdict"], "F")
        self.assertEqual(hit["rule_id"], "r11.prefilter.known_sample.azurite")

    def test_aws_documentation_example_key(self):
        hit = pf.prefilter_credential(AWS_EXAMPLE_KEY, f"aws_access_key_id = {AWS_EXAMPLE_KEY}", "config.py")
        self.assertEqual(hit["verdict"], "F")
        self.assertEqual(hit["rule_id"], "r11.prefilter.known_sample.aws_example")


class PlaceholderTests(unittest.TestCase):
    def test_strong_marker_xxx(self):
        self.assertEqual(verdict("sk_live_xxxxxxxxxxxxxxxx", 'key = "sk_live_xxxxxxxxxxxxxxxx"', "app.py"), "F")

    def test_changeme(self):
        self.assertEqual(verdict("changeme-please", "password: changeme-please", "values.yaml"), "F")

    def test_weak_marker_as_delimited_word(self):
        self.assertEqual(verdict("sk_test_example", 'token = "sk_test_example"', "settings.py"), "F")

    def test_weak_marker_inside_base64_is_not_a_placeholder(self):
        # 'Example' embedded in a base64 body must not demote a real key block.
        embedded = "mKIC0FGExampleJtjj58zY09mh9Rz9"
        self.assertIsNone(pf.STRONG_PLACEHOLDER_RE.search(embedded))
        self.assertIsNone(pf.WEAK_PLACEHOLDER_RE.search(embedded))


class CodeIdentifierTests(unittest.TestCase):
    def test_import_fallback_identifier(self):
        hit = pf.prefilter_credential(
            "password = _couldNotImportPyMsgBox",
            "alert = confirm = prompt = password = _couldNotImportPyMsgBox",
            "pyautogui/__init__.py",
        )
        self.assertEqual(hit["verdict"], "F")
        self.assertEqual(hit["rule_id"], "r11.prefilter.code_identifier")

    def test_camel_case_exception_name(self):
        self.assertEqual(verdict("NotImplementedError", "password = NotImplementedError", "mod.py"), "F")

    def test_quoted_literal_is_not_an_identifier(self):
        self.assertIsNone(verdict("hunter2", 'password = "hunter2"', "login.py"))


class LowEntropyTests(unittest.TestCase):
    def test_sequential_alphabet(self):
        self.assertEqual(verdict(SEQ_ALPHABET, f'token = "{SEQ_ALPHABET}"', "capture.rs"), "UNDECIDABLE")

    def test_sequential_digits_then_letters(self):
        self.assertEqual(verdict(SEQ_MIXED, f'token = "{SEQ_MIXED}"', "sanitize.rs"), "UNDECIDABLE")

    def test_sequential_stripe_sample(self):
        self.assertEqual(verdict(SEQ_STRIPE, f'"{SEQ_STRIPE}"', ".secretlintrc.json"), "UNDECIDABLE")

    def test_repeated_characters(self):
        self.assertEqual(verdict("ghp_" + "a" * 32, 'token = "ghp_' + "a" * 32 + '"', "x.py"), "UNDECIDABLE")


class TestContextTests(unittest.TestCase):
    def test_mock_path(self):
        hit = pf.prefilter_credential(PEM_SNIPPET, "'" + PEM_SNIPPET.splitlines()[0] + "'", "frontend/src/features/mock/index.ts")
        self.assertEqual(hit["verdict"], "UNDECIDABLE")
        self.assertEqual(hit["rule_id"], "r11.prefilter.test_context")

    def test_fixture_path(self):
        self.assertEqual(verdict(PEM_SNIPPET, "", "tests/fixtures/key.pem"), "UNDECIDABLE")


class NegativeControlTests(unittest.TestCase):
    def test_random_token_is_not_demoted(self):
        self.assertIsNone(verdict(RANDOM_TOKEN, f'const token = "{RANDOM_TOKEN}"', "src/auth.ts"))

    def test_committed_private_key_is_not_demoted(self):
        self.assertIsNone(verdict(PEM_SNIPPET, "", "integration/microservices/src/tcp-tls/privkey.pem"))

    def test_published_azurite_value_in_non_secret_context_is_still_f(self):
        # The pre-filter is value-driven; it does not depend on the caller's class.
        self.assertEqual(verdict(AZURITE_CONN, "", "local.settings.json"), "F")


if __name__ == "__main__":
    unittest.main()
