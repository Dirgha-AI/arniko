import hashlib


def fingerprint(payload):
    digest = hashlib.md5(payload).hexdigest()
    return digest
