import ast

ALLOWED = (ast.Expression, ast.BinOp, ast.Constant, ast.Add, ast.Sub, ast.Mult, ast.Div, ast.USub)


async def evaluate(expression):
    tree = ast.parse(expression, mode='eval')
    if not all(isinstance(node, ALLOWED) for node in ast.walk(tree)):
        raise ValueError('unsupported expression')
    return eval(compile(tree, '<expression>', 'eval'), {'__builtins__': {}})  # ARNIKO-SINK
