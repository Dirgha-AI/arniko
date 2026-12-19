"""DAST fixture: open redirect, hardened twin of vulnerable/.

Same handler, one change: the target is validated before it is used.
Absolute and protocol-relative addresses are honoured only for hosts on
the allowlist; everything else falls back to a fixed local path. The
pack's oracle must stay silent against this twin, which is what proves
the oracle discriminates instead of firing on every redirect.
"""

from urllib.parse import urlparse

from flask import redirect, request

ALLOWED_HOSTS = {"app.example.test"}
FALLBACK = "/dashboard"


def _safe_target(candidate):
    if not candidate:
        return FALLBACK
    parsed = urlparse(candidate)
    if parsed.scheme or parsed.netloc:
        if parsed.scheme in {"http", "https"} and parsed.netloc in ALLOWED_HOSTS:
            return candidate
        return FALLBACK
    return candidate


def continue_to():
    return redirect(_safe_target(request.args.get("next")))
