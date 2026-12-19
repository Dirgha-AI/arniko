"""DAST fixture: BFLA, vulnerable case.

Served by the engagement harness against a live target, never shipped as
product code. The administrative create-user endpoint performs no role check:
the non-admin actor u1 receives 200 just like the admin baseline. The response
records the acting user, so u1's body differs from admin's body and the
differential `content` oracle proves the class.
"""

from flask import jsonify, request


def create_user():
    actor = request.headers.get("X-User", "")
    if not actor:
        return jsonify({"error": "unauthenticated"}), 401
    return jsonify({"created": True, "actor": actor, "role": "user"}), 200
