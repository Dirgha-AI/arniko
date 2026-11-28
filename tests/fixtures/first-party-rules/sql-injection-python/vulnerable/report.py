from flask import request

DB = None


def fetch(cursor, value):
    cursor.execute("SELECT id, total FROM market WHERE desk = '" + value + "'")


def report():
    value = request.args.get("desk")
    fetch(DB.cursor(), value)
