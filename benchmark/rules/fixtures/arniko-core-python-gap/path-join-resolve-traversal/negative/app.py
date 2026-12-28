import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/summary")
def summary():
    return open(os.path.join("/srv/reports", "summary.txt")).read()


@app.route("/item")
def item():
    return open(os.path.join("/srv/reports", str(int(request.args.get("id"))))).read()
