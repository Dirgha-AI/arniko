import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/report")
def report():
    name = request.args.get("file")
    return open(os.path.join("/srv/reports", os.path.basename(name))).read()
