from flask import Flask, request
import subprocess, os
app = Flask(__name__)

import sqlite3

@app.route("/user")
def user():
    name = request.args.get("name")
    cursor = sqlite3.connect("app.db").cursor()
    return cursor.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall()
