from flask import make_response, request
from markupsafe import escape


def search():
    term = request.args.get("q")
    body = f"<p>No results for {escape(term)}</p>"
    return make_response(body)
