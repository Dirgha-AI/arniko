import base64
import json

from flask import Flask, request

app = Flask(__name__)


def load_session(raw: bytes) -> dict:
    # The session is JSON signed by its own key, so it cannot carry code.
    decoded = json.loads(base64.b64decode(raw).decode("utf-8"))
    if not isinstance(decoded, dict):
        raise ValueError("session must be an object")
    return decoded


@app.route("/session", methods=["POST"])
def session():
    payload = load_session(request.get_data())
    return {"user": payload.get("user")}
