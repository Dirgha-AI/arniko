import subprocess


def list_dir(directory):
    return subprocess.check_output('ls ' + directory, shell=True, text=True)  # ARNIKO-SINK
