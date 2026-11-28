import random

from flask import Flask, request

app = Flask(__name__)


def issue_code() -> str:
    return "%06d" % random.randint(0, 999999)


@app.route("/otp", methods=["POST"])
def otp():
    code = issue_code()
    return {"code": code, "sent_to": request.form.get("phone")}
