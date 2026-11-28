import os
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    return os.popen("ping -c 1 " + host).read()


@app.route("/backup")
def backup():
    target = request.args.get("target")
    subprocess.run("tar czf /tmp/backup.tgz " + target, shell=True, check=False)
    return "ok"
