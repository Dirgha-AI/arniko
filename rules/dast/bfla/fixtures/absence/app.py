"""DAST fixture: BFLA, absence case.

The administrative create-user surface does not exist at all: every request
returns 404. There is nothing for the non-admin probe to reach, so the
differential oracle must answer not-proved (the candidate is a refusal).
Silence here keeps a missing endpoint from reading as a role-checked one.
"""

from flask import jsonify


def create_user():
    return jsonify({"error": "not found"}), 404
