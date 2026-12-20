"""DAST fixture: BOLA, absence case.

The user-record surface does not exist at all: every request returns 404.
There is nothing for the cross-tenant probe to reach, so the differential
oracle must answer not-proved (the candidate is a refusal). Silence here keeps
a missing endpoint from reading as an access-controlled one.
"""

from flask import jsonify


def get_user(user_id):
    return jsonify({"error": "not found"}), 404
