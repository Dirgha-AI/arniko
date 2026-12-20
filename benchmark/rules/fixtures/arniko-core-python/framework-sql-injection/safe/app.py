from flask import Flask, request, jsonify
from shop.models import Order

app = Flask(__name__)


@app.route("/orders")
def orders():
    status = request.args.get("status")
    rows = Order.objects.extra(where=["status = %s"], params=[status])
    return jsonify([row.id for row in rows])
