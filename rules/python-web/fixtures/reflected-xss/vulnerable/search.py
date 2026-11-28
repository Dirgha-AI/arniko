from flask import make_response, request


def search():
    term = request.args.get("q")
    body = f"<p>No results for {term}</p>"
    return make_response(body)
