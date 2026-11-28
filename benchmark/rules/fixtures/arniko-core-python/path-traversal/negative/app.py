from flask import Flask, request
import subprocess, os
app = Flask(__name__)

@app.route("/summary")
def summary():
    request.args.get("name")
    return open("/srv/reports/summary.txt").read()
