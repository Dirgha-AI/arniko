from flask import Flask, request
import subprocess
app = Flask(__name__)
ALLOWED = {"identify", "thumbnail"}

@app.route("/convert")
def convert():
    name = request.args.get("name")
    if name not in ALLOWED:
        return "unknown tool", 400
    return subprocess.call(["convert", name])
