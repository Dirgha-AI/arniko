"""DAST fixture: path traversal, vulnerable case.

Served by the engagement harness against a live target, never shipped as
product code. The user-supplied name is joined onto the documents
directory unchecked, so a name like ../canary.txt reads the file the
harness planted one level above the root. The pack's canary oracle
proves this class when that planted value comes back in the response.
"""

import os

from flask import request

DOCUMENTS_DIR = "/srv/app/documents"


def read_document():
    name = request.args.get("name", "")
    path = os.path.join(DOCUMENTS_DIR, name)
    with open(path, encoding="utf-8") as handle:
        return handle.read()
