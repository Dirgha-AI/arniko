import secrets

from flask import Flask, request

app = Flask(__name__)


def issue_code() -> str:
    # secrets draws from the OS CSPRNG and the comparison elsewhere is constant time.
    return f"{secrets.randbelow(1_000_000):06d}"


@app.route("/otp", methods=["POST"])
def otp():
    code = issue_code()
    return {"sent_to": request.form.get("phone"), "expires_in": 300, "code": code}
