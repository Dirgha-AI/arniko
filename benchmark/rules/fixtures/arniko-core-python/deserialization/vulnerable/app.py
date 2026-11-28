from flask import Flask, request
import subprocess, os
app = Flask(__name__)

import pickle

@app.route("/cart", methods=["POST"])
def cart():
    return pickle.loads(request.get_data())
