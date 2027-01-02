#!/usr/bin/env python3
"""R11 credential pre-filter - runs before a mechanical secrets T is surfaced.

The mechanical secrets tier asks one literal question: does the shipped rule
regex match the cited bytes? That is necessary but not sufficient for a
credential-exposure claim. This module demotes a regex match that is
demonstrably not a live credential:

  F            the matched text is not a credential at all -
               a published emulator/sample value, an explicit placeholder,
               or a bare code identifier (a function/exception name or an
               import fallback such as ``_couldNotImportPyMsgBox``).
  UNDECIDABLE  the matched text may or may not be a credential -
               low-entropy / sequential / repeated-character material, or a
               test/mock/fixture path. Routed to a model instead of asserted.

A pre-filter hit never upgrades a decision and never turns T into a stronger
claim. The wording of any surviving mechanical T is "rule-matched in the
cited source", never "confirmed live credential".

Pure functions, CPU only, no model call.
"""
import hashlib
import math
import re
from collections import Counter

# The Azurite storage emulator's fixed development account. It is a published
# sample, not a credential; the account name alone identifies it and no key
# material is embedded here.
AZURITE_ACCOUNT = "devstoreaccount1"

# Values a rule may match that are documentation placeholders, not secrets.
# Weak markers (example/fake/sample) only count as delimited words outside a
# base64 run: a PEM body can contain them by chance.
STRONG_PLACEHOLDER_RE = re.compile(
    r"(?ix)"
    r"(x{3,}"
    r"|changeme|change[-_]?me"
    r"|placeholder|dummy|redacted"
    r"|not[-_]?a[-_]?real|notreal"
    r"|your[-_]?(?:api|secret|token|key|password)"
    r"|<[^>\n]{1,40}>"
    r"|\$\{[^}\n]+\})"
)
WEAK_PLACEHOLDER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9+/=])(?:example|fake|sample)(?![A-Za-z0-9+/=])"
)

# Paths whose contents are test data by construction.
TEST_PATH_RE = re.compile(
    r"(?i)(?:^|/)("
    r"mocks?|__mocks__|fixtures?|testdata|test[-_]data|tests?|specs?"
    r"|examples?|samples?|demo|sandbox|allowlists?"
    r")(?:/|$)"
    r"|secretlintrc|gitleaksignore|\.gitleaks"
)

IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
CODE_LITERALS = {"None", "True", "False", "null", "undefined", "NotImplemented"}


def shannon_entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def longest_ascending_run(text):
    """Longest run of consecutive ascending characters within one class."""
    best = cur = 1
    for a, b in zip(text, text[1:]):
        same_class = (a.isdigit() and b.isdigit()) or (a.islower() and b.islower())
        if same_class and ord(b) - ord(a) == 1:
            cur += 1
        else:
            cur = 1
        best = max(best, cur)
    return best


def longest_repeat(text):
    best = cur = 1
    for a, b in zip(text, text[1:]):
        cur = cur + 1 if a == b else 1
        best = max(best, cur)
    return best


def _assignment_rhs(line):
    """The unquoted right-hand side of the last assignment on the line."""
    seps = list(re.finditer(r"[:=]", line or ""))
    if not seps:
        return ""
    rhs = line[seps[-1].end():].strip()
    if rhs[:1] in ("'", '"'):
        return ""
    parts = rhs.split()
    return parts[0].rstrip(",;") if parts else ""


def _is_code_identifier(rhs):
    if not rhs or not IDENTIFIER_RE.match(rhs):
        return False
    if rhs in CODE_LITERALS:
        return True
    if re.search(r"\d", rhs):
        return False
    return bool(rhs.startswith("_") or re.search(r"[a-z][A-Z]", rhs) or re.match(r"^[A-Z][a-z]", rhs))


def _known_sample(text):
    if AZURITE_ACCOUNT in text:
        return "r11.prefilter.known_sample.azurite", "published Azurite emulator account, not a live credential"
    if re.search(r"(?:AKIA|ASIA)[0-9A-Z]{16}", text) and "EXAMPLE" in text.upper():
        return "r11.prefilter.known_sample.aws_example", "AWS documentation example key, not a live credential"
    return None


def prefilter_credential(match_text, line_text, path, window_text=""):
    """Return {verdict, rule_id, reason} when a mechanical T must be demoted."""
    text = match_text or ""
    line = line_text or ""
    path = path or ""

    hit = _known_sample(text)
    if hit:
        return {"verdict": "F", "rule_id": hit[0], "reason": hit[1]}

    m = STRONG_PLACEHOLDER_RE.search(text) or WEAK_PLACEHOLDER_RE.search(text)
    if m:
        digest = hashlib.sha256(m.group(0).encode()).hexdigest()[:12]
        return {
            "verdict": "F",
            "rule_id": "r11.prefilter.placeholder",
            "reason": f"placeholder marker sha256:{digest} in the matched value, not a credential",
        }

    rhs = _assignment_rhs(line)
    if _is_code_identifier(rhs):
        return {
            "verdict": "F",
            "rule_id": "r11.prefilter.code_identifier",
            "reason": "the assigned value is a code identifier (function/exception name or import fallback), not a literal credential",
        }

    run = longest_ascending_run(text)
    rep = longest_repeat(text)
    ent = shannon_entropy(text)
    if run >= 6 or rep >= 8 or (len(text) >= 16 and ent < 2.5):
        return {
            "verdict": "UNDECIDABLE",
            "rule_id": "r11.prefilter.low_entropy",
            "reason": f"low-entropy material (ascending run {run}, repeat run {rep}, entropy {ent:.2f}); needs a model",
        }

    if TEST_PATH_RE.search(path):
        return {
            "verdict": "UNDECIDABLE",
            "rule_id": "r11.prefilter.test_context",
            "reason": "cited path is test/mock/fixture data; needs a model",
        }

    return None
