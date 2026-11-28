import hashlib


def store_password(password):
    digest = hashlib.md5(password).hexdigest()
    return digest
