import base64
import pickle

from flask import Flask, request

app = Flask(__name__)


def load_session(raw: bytes) -> dict:
    return pickle.loads(base64.b64decode(raw))


@app.route("/session", methods=["POST"])
def session():
    payload = load_session(request.get_data())
    return {"user": payload.get("user")}
