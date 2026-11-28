import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'public')


def read_doc(name):
    path = os.path.join(ROOT, name)
    if not os.path.realpath(path).startswith(os.path.realpath(ROOT) + os.sep):
        raise ValueError('path escapes the document root')
    with open(path, encoding='utf-8') as handle:  # ARNIKO-SINK
        return handle.read()
