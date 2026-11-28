
import hashlib

def fingerprint(data, algorithm):
    # MD5 was removed from this module: the algorithm is now chosen by the caller.
    return hashlib.new(algorithm, data).hexdigest()
