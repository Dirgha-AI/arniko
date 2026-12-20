"""DAST fixture: path traversal, hardened twin of vulnerable/.

Same endpoint, one change: the joined path is resolved and required to
stay inside the documents root before anything is read. Encoded and
plain traversal sequences resolve to the same outside path and are
refused the same way. The pack's canary oracle must stay silent against
this twin, which is what proves it discriminates.
"""

from pathlib import Path

from flask import request

DOCUMENTS_DIR = Path("/srv/app/documents").resolve()


def read_document():
    name = request.args.get("name", "")
    path = (DOCUMENTS_DIR / name).resolve()
    if not path.is_relative_to(DOCUMENTS_DIR):
        return "not found", 404
    return path.read_text(encoding="utf-8")
