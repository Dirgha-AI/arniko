from flask import Flask, request
import subprocess, os
app = Flask(__name__)

@app.route("/report")
def report():
    name = request.args.get("name")
    return open(os.path.join("/srv/reports", os.path.basename(name))).read()
