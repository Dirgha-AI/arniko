import tempfile


def prepare(ready):
    if ready: path = tempfile.mktemp()
    return path
