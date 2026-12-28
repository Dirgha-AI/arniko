import logging
import sqlite3

from flask import Flask, request

app = Flask(__name__)
logger = logging.getLogger(__name__)


@app.route("/count")
def count():
    cursor = sqlite3.connect("app.db").cursor()
    logger.info("count asked for by {}".format(request.args.get("by")))
    return cursor.execute("SELECT count(*) FROM sessions").fetchone()
