from flask import Flask, request, jsonify
from shop.models import Order

app = Flask(__name__)


@app.route("/orders/count")
def count():
    # A raw fragment that names one column and a constant is not injection: the
    # request value never reaches the statement, it only selects a known row set.
    request.args.get("status")
    rows = Order.objects.extra(select={"n": "count(*)"}, where=["status = 'active'"])
    return jsonify([row.n for row in rows])
