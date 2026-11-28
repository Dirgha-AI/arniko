import subprocess


def log(branch):
    return subprocess.run("git log " + branch, shell=True)
