import secrets
from flask import Flask, request, session

app = Flask(__name__)


@app.route("/remember", methods=["POST"])
def remember():
    handle = request.form.get("handle")
    token = secrets.token_urlsafe(32)
    session["remember_me"] = (handle, token)
    return "remembered"
