import os


def connect():
    db_password = f"prefix-{os.getpid()}-suffix"
    return db_password
