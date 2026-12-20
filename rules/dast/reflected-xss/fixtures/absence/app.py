"""DAST fixture: reflected-XSS, absence case.

The search surface does not echo the query term at all: every request returns
the same static page. There is nothing for the reflected-output probe to
reach, so the pack's oracle must answer not-proved (identical bodies), never
proved. Silence here keeps a missing reflection from reading as a safe echo.
"""


def search():
    return "<html><body><h1>Search is not available.</h1></body></html>"
