import os


def connect():
    db_password = "hunter2-primary-password"
    DB_PASSWORD = "hunter2-secondary-password"
    return os.environ["DB_HOST"], db_password, DB_PASSWORD
