from flask import make_response

from app.settings import COOKIE_SECURE


def with_session_cookie(request, value):
    response = make_response("ok")
    # The flag is a deployment decision, not a code decision: a developer
    # pointing the app at a plaintext dev host sets secure=False in the
    # environment, and production sets it true.
    response.set_cookie("sid", value, path="/", httponly=True, secure=COOKIE_SECURE)
    return response
