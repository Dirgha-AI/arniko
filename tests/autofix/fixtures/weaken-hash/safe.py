import hashlib


def fingerprint(payload):
    digest = hashlib.sha256(payload).hexdigest()
    return digest
