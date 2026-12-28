import importlib

from flask import Flask, request

app = Flask(__name__)


@app.route("/load")
def load():
    return importlib.import_module(request.args.get("module")).__name__
