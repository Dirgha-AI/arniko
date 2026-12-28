import importlib

MODULES = {"json": "json", "yaml": "yaml"}


def load(name):
    return importlib.import_module(MODULES[name])


def load_json():
    return importlib.import_module("json")
