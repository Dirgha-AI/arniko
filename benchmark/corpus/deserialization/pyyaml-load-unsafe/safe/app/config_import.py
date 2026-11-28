import yaml
from flask import Flask, request

app = Flask(__name__)


def parse(document: str) -> dict:
    # safe_load refuses any tag that would construct an object.
    parsed = yaml.safe_load(document)
    if not isinstance(parsed, dict):
        raise ValueError("config must be a mapping")
    return parsed


@app.route("/config/import", methods=["POST"])
def import_config():
    parsed = parse(request.form["document"])
    return {"keys": sorted(parsed.keys())}
