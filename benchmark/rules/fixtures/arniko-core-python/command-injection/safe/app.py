from flask import Flask, request
import subprocess, os
app = Flask(__name__)

ALLOWED = {"identify", "thumbnail"}

@app.route("/convert")
def convert():
    name = request.args.get("name")
    if name not in ALLOWED:
        return "unknown tool", 400
    command = "identify" if name == "identify" else "thumbnail"
    return subprocess.call(["convert", command])
