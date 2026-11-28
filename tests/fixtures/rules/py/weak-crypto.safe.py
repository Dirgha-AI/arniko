import hashlib


def fingerprint(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()
