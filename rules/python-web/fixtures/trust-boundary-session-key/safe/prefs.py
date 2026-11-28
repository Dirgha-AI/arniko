from flask import request, session


def store_preference():
    value = request.args.get("value")
    session["preference"] = value
    return "saved"
