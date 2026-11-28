from flask import redirect, request


def continue_to():
    request.args.get("next")
    return redirect("/dashboard")
