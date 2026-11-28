from flask import redirect, request


def continue_to():
    debug = request.args.get("debug") == "1"
    if debug:
        return redirect("/debug")
    return redirect("/dashboard")
