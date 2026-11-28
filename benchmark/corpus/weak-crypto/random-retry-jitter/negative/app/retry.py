import random
import time


def backoff(attempt: int) -> float:
    base = min(30.0, 0.5 * (2 ** attempt))
    return base + random.random() * 0.5


def with_retries(call, attempts: int = 5):
    for attempt in range(attempts):
        try:
            return call()
        except OSError:
            time.sleep(backoff(attempt))
    return call()
