from flask import Flask, request
import subprocess
app = Flask(__name__)

@app.route("/convert")
def convert():
    name = request.args.get("name")
    return subprocess.call("convert " + name, shell=True)
