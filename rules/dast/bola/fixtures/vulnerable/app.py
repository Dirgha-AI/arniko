"""DAST fixture: BOLA, vulnerable case.

Served by the engagement harness against a live target, never shipped as
product code. The user-record endpoint looks up the record named in the path
and returns it without checking that the X-User actor owns it. Actor u1
reading u2's record gets u2's JSON (200), while u1's baseline read of its own
record gets u1's JSON (200), so the differential `content` oracle proves the
class.
"""

from flask import jsonify, request

USERS = {
    "u1": {"id": "u1", "email": "u1@example.invalid", "tenant": "t1"},
    "u2": {"id": "u2", "email": "u2@example.invalid", "tenant": "t2"},
}


def get_user(user_id):
    actor = request.headers.get("X-User", "")
    if not actor:
        return jsonify({"error": "unauthenticated"}), 401
    record = USERS.get(user_id)
    if record is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(record), 200
