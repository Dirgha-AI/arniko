import json

from flask import request


def load_state(payload):
    return json.loads(payload)


def restore():
    return load_state(request.get_data())
