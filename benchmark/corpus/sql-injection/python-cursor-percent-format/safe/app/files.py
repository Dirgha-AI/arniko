import psycopg2

from flask import Flask, request

app = Flask(__name__)


def connection():
    return psycopg2.connect("")


def find(owner: str):
    cursor = connection().cursor()
    # The placeholder makes psycopg2 send the value separately from the statement.
    cursor.execute("SELECT id, path FROM files WHERE owner = %s", (owner,))
    return cursor.fetchall()


@app.route("/files", methods=["GET"])
def files():
    return {"files": find(request.args.get("owner"))}
