import os
import tempfile


def write_report(body):
    _arniko_fd, path = tempfile.mkstemp(suffix=".json")
    os.close(_arniko_fd)
    with open(path, "w") as handle:
        handle.write(body)
    return path
