from flask import Flask, request
from sqlalchemy import create_engine, text

app = Flask(__name__)
engine = create_engine("postgresql://app@localhost/catalogue")


def search(term: str, table: str) -> list:
    session = engine.connect()
    statement = text(f"SELECT id, name FROM {table} WHERE name LIKE '%{term}%'")
    return [dict(row) for row in session.execute(statement)]


@app.route("/search", methods=["GET"])
def search_route():
    term = request.args.get("q")
    table = request.args.get("table", "products")
    return {"results": search(term, table)}
