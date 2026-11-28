import ast
from flask import request


def run_expression():
    expression = request.form.get("expression")
    try:
        return ast.literal_eval(expression)
    except (ValueError, SyntaxError):
        return "error"
