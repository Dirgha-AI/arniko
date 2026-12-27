import json
import pickle

import numpy as np
from flask import Flask, request

app = Flask(__name__)


@app.route("/session", methods=["POST"])
def restore():
    return str(json.loads(request.get_data()))


def load_json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def load_numpy(path):
    return np.load(path)


class Loader:
    def load(self, value):
        return value

    def restore(self, value):
        return self.load(value)
