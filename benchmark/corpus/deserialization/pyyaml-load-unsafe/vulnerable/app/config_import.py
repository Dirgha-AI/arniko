import yaml
from flask import Flask, request

app = Flask(__name__)


def parse(document: str) -> dict:
    return yaml.load(document)


@app.route("/config/import", methods=["POST"])
def import_config():
    parsed = parse(request.form["document"])
    return {"keys": sorted(parsed.keys())}
