import pickle

from flask import request


def load_state(payload):
    # The source is one call away from the sink, which is how a codebase that
    # separates a request from its decoding looks.
    return pickle.loads(payload)


def restore():
    return load_state(request.get_data())
