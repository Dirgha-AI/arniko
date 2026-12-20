"""DAST fixture: open redirect, vulnerable case.

Served by the engagement harness against a live target, never shipped as
product code. The user-supplied address goes straight into the redirect,
so the pack's differential probes prove this class against the running
app: external and protocol-relative values are honoured as given.
"""

from flask import redirect, request


def continue_to():
    target = request.args.get("next", "/dashboard")
    return redirect(target)
