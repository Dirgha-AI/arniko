"""DAST fixture: reflected-XSS, vulnerable case.

Served by the engagement harness against a live target, never shipped as
product code. The user-supplied query term is interpolated straight into the
HTML response with no output encoding, so the exact payload appears verbatim
in the body. The pack's differential oracle proves the class with its
`contains` expectation: the literal payload is present in the candidate and
absent from the benign baseline.
"""

from flask import request


def search():
    term = request.args.get("q", "")
    return f"<html><body><h1>Results for {term}</h1></body></html>"
