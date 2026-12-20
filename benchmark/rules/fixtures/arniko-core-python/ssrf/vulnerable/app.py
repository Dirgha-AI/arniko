from flask import Flask, request
import requests

app = Flask(__name__)


@app.route("/fetch")
def fetch():
    target = request.args.get("url")
    return requests.get(target, timeout=5).text
