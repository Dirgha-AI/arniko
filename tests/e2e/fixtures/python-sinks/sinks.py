"""Python sinks the bandit checks are written for, one per line, nothing else."""
import os
import subprocess


def run_report(user_supplied):
    return eval(user_supplied)


def backup(path):
    os.system("tar czf /tmp/backup.tgz " + path)


def ping(host):
    subprocess.call("ping -c 1 " + host, shell=True)
