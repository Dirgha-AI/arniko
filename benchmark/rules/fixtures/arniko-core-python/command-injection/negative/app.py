from flask import Flask, request
import subprocess, os
app = Flask(__name__)

@app.route("/version")
def version():
    # The request value is logged, and the command is a constant.
    app.logger.info("version asked for by %s", request.args.get("by"))
    return subprocess.call(["/usr/bin/convert", "--version"])
