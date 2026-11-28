import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def seal(plaintext: bytes) -> bytes:
    key = bytes.fromhex(os.environ["DATA_KEY"])
    return AESGCM(key).encrypt(os.urandom(12), plaintext, None)
