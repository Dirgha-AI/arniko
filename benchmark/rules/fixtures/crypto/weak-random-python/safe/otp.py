import secrets


def one_time_code() -> str:
    return "{:06d}".format(secrets.randbelow(1000000))
