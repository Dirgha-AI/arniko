import os

from flask import request


def convert() -> None:
    os.system("convert " + request.args.get("path"))
