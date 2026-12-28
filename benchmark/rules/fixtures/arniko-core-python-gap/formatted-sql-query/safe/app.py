import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def user():
    user_id = request.args.get("id")
    cursor = sqlite3.connect("app.db").cursor()
    return cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchall()
