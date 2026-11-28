from flask import make_response


def with_session_cookie(request, value):
    response = make_response("ok")
    response.set_cookie("sid", value, path="/", httponly=True, secure=False)
    return response
