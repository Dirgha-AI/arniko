"""DAST fixture: BFLA, hardened twin of vulnerable/.

Same endpoint, one change: the create-user function requires the admin role.
The admin baseline still succeeds with 200, while non-admin actor u1 is
refused with 403. The differential oracle must stay silent on the refusal: a
403 is never proof that the attack succeeded.
"""

from flask import jsonify, request


def create_user():
    actor = request.headers.get("X-User", "")
    if not actor:
        return jsonify({"error": "unauthenticated"}), 401
    if actor != "admin":
        return jsonify({"error": "forbidden"}), 403
    return jsonify({"created": True, "actor": actor, "role": "user"}), 200
