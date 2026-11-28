import os


def connect():
    db_password = os.environ["ARNIKO_DB_PASSWORD"]
    return os.environ["DB_HOST"], db_password
