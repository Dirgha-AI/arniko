from flask import request

PAYLOAD = {}


def collect():
    field = request.args.get("field")
    PAYLOAD[field] = "kept"
    return dict(PAYLOAD)
