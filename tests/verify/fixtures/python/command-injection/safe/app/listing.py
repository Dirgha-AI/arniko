import subprocess


def list_dir(directory):
    return subprocess.check_output(['ls', directory], text=True)  # ARNIKO-SINK
