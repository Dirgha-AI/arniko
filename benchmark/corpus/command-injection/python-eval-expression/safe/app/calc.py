import ast
import operator

from flask import Flask, request

app = Flask(__name__)

OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv}


@app.route("/calc", methods=["POST"])
def calc():
    # The expression is parsed and walked; only arithmetic nodes are evaluated,
    # so a call or a name in the string has nowhere to go.
    def walk(node: ast.AST) -> float:
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return float(node.value)
        if isinstance(node, ast.BinOp) and type(node.op) in OPS:
            return OPS[type(node.op)](walk(node.left), walk(node.right))
        raise ValueError("only arithmetic is allowed")

    expression = request.get_json()["expression"]
    return {"result": walk(ast.parse(expression, mode="eval").body)}
