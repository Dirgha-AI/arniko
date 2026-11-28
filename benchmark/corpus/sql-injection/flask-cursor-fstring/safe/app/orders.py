import sqlite3

from flask import Flask, request

app = Flask(__name__)


def connection() -> sqlite3.Connection:
    return sqlite3.connect("/srv/data/orders.db")


@app.route("/orders", methods=["GET"])
def orders():
    customer = request.args.get("customer")
    cursor = connection().cursor()
    # A bound parameter: the statement is fixed and the value cannot be syntax.
    cursor.execute("SELECT id, total FROM orders WHERE customer = ?", (customer,))
    return {"orders": cursor.fetchall()}
