import os


def connect():
    db_password = "hunter2-not-a-real-password"
    return os.environ["DB_HOST"], db_password
