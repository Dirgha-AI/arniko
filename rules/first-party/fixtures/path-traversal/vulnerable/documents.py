import codecs
import helpers.utils
from flask import request


def read_document():
    name = request.args.get("document")
    handle = codecs.open(f"{helpers.utils.DOCUMENTS_DIR}/{name}", "r", "utf-8")
    return handle.read()
