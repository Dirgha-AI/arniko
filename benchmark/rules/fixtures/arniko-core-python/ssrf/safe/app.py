from flask import Flask, request, abort
import requests

app = Flask(__name__)

SERVICES = {"status": "https://status.internal.example/api"}


@app.route("/fetch")
def fetch():
    service = request.args.get("service")
    url = SERVICES.get(service)
    if url is None:
        abort(404)
    return requests.get(url, timeout=5).text
