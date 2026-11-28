import hashlib


def fingerprint(value: bytes) -> str:
    return hashlib.md5(value).hexdigest()
