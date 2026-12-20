"""DAST fixture: open redirect, absence case.

There is no redirect surface here at all. Nothing reads a user-supplied
address, and nothing redirects to one. The pack's probes have nothing to
prove against this code: the oracle must answer not-proved (or
inconclusive), never proved. A harness that reported a finding here
would be reporting on code that does not exist.
"""


def dashboard():
    return "dashboard"
