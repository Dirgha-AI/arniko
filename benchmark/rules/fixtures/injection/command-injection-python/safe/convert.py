import subprocess

from flask import request


def convert() -> None:
    subprocess.run(["convert", request.args.get("path")], shell=False)
