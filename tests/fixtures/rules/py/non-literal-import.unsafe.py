import importlib


def load(request):
    return importlib.import_module(request.args.get("module"))
