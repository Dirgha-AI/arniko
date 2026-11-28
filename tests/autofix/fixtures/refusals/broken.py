import hashlib


def digest(raw):
    return hashlib.md5(raw.hexdigest()
