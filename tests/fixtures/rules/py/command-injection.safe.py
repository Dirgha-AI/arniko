import re
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    if not re.fullmatch(r"[a-z0-9.-]+", host):
        return "bad host", 400
    return subprocess.run(["ping", "-c", "1", host], capture_output=True, check=False).stdout
