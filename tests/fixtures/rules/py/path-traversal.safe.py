import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/report")
def report():
    name = os.path.basename(request.args.get("file", ""))
    with open(os.path.join("/srv/reports", name)) as handle:
        return handle.read()
