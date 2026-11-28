from flask import Flask, request
import subprocess, os
app = Flask(__name__)

import sqlite3

@app.route("/count")
def count():
    request.args.get("table")
    cursor = sqlite3.connect("app.db").cursor()
    return cursor.execute("SELECT count(*) FROM sessions").fetchone()
