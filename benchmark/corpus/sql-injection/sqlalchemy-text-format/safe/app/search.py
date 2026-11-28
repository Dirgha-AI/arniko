from flask import Flask, request
from sqlalchemy import create_engine, text

app = Flask(__name__)
engine = create_engine("postgresql://app@localhost/catalogue")

TABLES = {"products": "products", "suppliers": "suppliers"}


def search(term: str, table: str) -> list:
    session = engine.connect()
    # The table name comes from a fixed set and the term is bound.
    statement = text(f"SELECT id, name FROM {TABLES[table]} WHERE name LIKE :term")
    return [dict(row) for row in session.execute(statement, {"term": f"%{term}%"})]


@app.route("/search", methods=["GET"])
def search_route():
    term = request.args.get("q")
    table = request.args.get("table", "products")
    return {"results": search(term, table)}
