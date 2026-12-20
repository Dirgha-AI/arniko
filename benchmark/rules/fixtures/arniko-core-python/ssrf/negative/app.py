from flask import Flask, request
import requests

from config import UPSTREAM

app = Flask(__name__)


@app.route("/status")
def status():
    # The URL is fixed at deploy time; the request value only rides along as a
    # header, so the caller cannot choose which host the server reaches.
    token = request.headers.get("X-Token")
    url = UPSTREAM + "/v1/status"
    return requests.get(url, headers={"authorization": token}, timeout=5).text
