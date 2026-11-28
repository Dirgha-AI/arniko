from flask import make_response, request


def search():
    term = request.args.get("q")
    if len(term) > 200:
        return make_response("<p>Query too long</p>")
    return make_response("<p>Search complete</p>")
