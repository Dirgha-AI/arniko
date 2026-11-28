import subprocess


def status():
    return subprocess.check_output(["git", "status", "--short"], shell=True)
