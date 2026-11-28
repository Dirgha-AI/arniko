from flask import Flask, request
import subprocess, os
app = Flask(__name__)

import json

@app.route("/cart", methods=["POST"])
def cart():
    return json.loads(request.get_data())
