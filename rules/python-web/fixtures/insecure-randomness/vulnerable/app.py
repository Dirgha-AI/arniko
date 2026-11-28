import random
from flask import Flask, request, session

app = Flask(__name__)


@app.route("/remember", methods=["POST"])
def remember():
    handle = request.form.get("handle")
    token = random.randint(0, 2**31)
    session["remember_me"] = (handle, token)
    return "remembered"
