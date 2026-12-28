from urllib.request import urlopen

from flask import Flask

app = Flask(__name__)


@app.route("/fetch")
def fetch():
    return urlopen("https://example.com/data").read()
