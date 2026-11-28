import random


def one_time_code() -> str:
    return "{:06d}".format(random.randint(100000, 999999))
