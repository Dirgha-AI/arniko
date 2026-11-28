import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'public')


def read_doc(name):
    """Sanitising to a basename keeps every read inside the root."""
    with open(os.path.join(ROOT, os.path.basename(name)), encoding='utf-8') as handle:  # ARNIKO-SINK
        return handle.read()
