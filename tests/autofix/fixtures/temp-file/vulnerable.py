import tempfile


def write_report(body):
    path = tempfile.mktemp(suffix=".json")
    with open(path, "w") as handle:
        handle.write(body)
    return path
