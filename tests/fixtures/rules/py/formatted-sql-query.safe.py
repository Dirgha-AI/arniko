import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def find_user():
    user_id = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return str(cur.fetchall())
