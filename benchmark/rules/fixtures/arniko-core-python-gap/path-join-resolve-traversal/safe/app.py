import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/report")
def report():
    return open(os.path.join("/srv/reports", os.path.basename(request.args.get("name")))).read()
