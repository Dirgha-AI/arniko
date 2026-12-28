from urllib.parse import quote
from urllib.request import urlopen

from flask import Flask, request

app = Flask(__name__)


@app.route("/fetch")
def fetch():
    return urlopen(quote(request.args.get("url", ""))).read()
