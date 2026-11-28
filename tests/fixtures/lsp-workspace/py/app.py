from flask import Flask, request

app = Flask(__name__)


@app.get("/user")
def user():
    uid = request.args.get("id")
    return run("SELECT * FROM users WHERE id = " + uid)


def run(query):
    return [query]
