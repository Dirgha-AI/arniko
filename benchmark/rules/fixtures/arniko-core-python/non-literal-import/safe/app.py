import importlib


def load():
    return importlib.import_module("json").__name__
