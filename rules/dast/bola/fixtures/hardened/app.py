"""DAST fixture: BOLA, hardened twin of vulnerable/.

Same endpoint, one change: the lookup checks that the X-User actor owns the
requested record. Actor u1 reading u2's record is refused with 403, while the
baseline read of u1's own record still succeeds with 200. The differential
oracle must stay silent on the refusal: a 403 is never proof that the attack
succeeded.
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
    if record["id"] != actor:
        return jsonify({"error": "forbidden"}), 403
    return jsonify(record), 200
