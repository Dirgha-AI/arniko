from flask import request


def run_expression():
    expression = request.form.get("expression")
    try:
        return exec(expression)
    except Exception:
        return "error"
