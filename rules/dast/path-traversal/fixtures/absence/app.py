"""DAST fixture: path traversal, absence case.

No filesystem path is ever built from user input here. Documents are
served from an in-memory table keyed by id, so there is no root to
escape from and nothing for a traversal probe to reach. The pack's
oracle must answer not-proved (or inconclusive), never proved: a canary
value cannot come back from code that never opens a file.
"""

DOCUMENTS = {
    "welcome": "Welcome to the documents service.",
    "handbook": "Handbook, revision 4.",
}


def read_document(document_id):
    return DOCUMENTS.get(document_id, "not found")
