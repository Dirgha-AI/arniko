import hashlib


def store(password):
    password_hash = hashlib.new("md5", password).hexdigest()
    return password_hash
