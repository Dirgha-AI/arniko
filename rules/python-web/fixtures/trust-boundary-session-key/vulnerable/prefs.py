from flask import request, session


def store_preference():
    key = request.args.get("key")
    session[key] = "saved"
    return "saved"
