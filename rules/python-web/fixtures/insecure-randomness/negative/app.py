import random
import time

BALANCE = 4


def retry_delay():
    delay = random.randint(1, 5)
    time.sleep(delay)
    return delay


def jittered_poll(attempts):
    return [retry_delay() for _ in range(attempts)]
