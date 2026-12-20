"""DAST fixture: reflected-XSS, hardened twin of vulnerable/.

Same endpoint, one change: the query term is HTML-escaped before it reaches
the response, so the script literal no longer appears verbatim (it becomes
`&lt;script&gt;...`). The pack's `contains` oracle must not prove this twin;
escaped output is inconclusive for a contains expectation, never proved
(decision 0040).
"""

from html import escape

from flask import request


def search():
    term = escape(request.args.get("q", ""), quote=True)
    return f"<html><body><h1>Results for {term}</h1></body></html>"
