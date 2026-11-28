from flask import request

DB = None

STATEMENTS = {
    "open": "SELECT id, total FROM market WHERE state = 'open'",
    "closed": "SELECT id, total FROM market WHERE state = 'closed'",
    "all": "SELECT id, total FROM market",
}


def fetch(cursor, kind):
    cursor.execute(STATEMENTS[kind])


def report():
    kind = request.args.get("state")
    fetch(DB.cursor(), kind)
