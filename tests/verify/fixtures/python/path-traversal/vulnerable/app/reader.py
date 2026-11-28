import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'public')


def read_doc(name):
    with open(os.path.join(ROOT, name), encoding='utf-8') as handle:  # ARNIKO-SINK
        return handle.read()
