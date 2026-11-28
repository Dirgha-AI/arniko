from flask import redirect, request


def continue_to():
    target = request.args.get("next")
    return redirect(target)
