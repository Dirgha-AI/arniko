import codecs
import helpers.utils
from flask import request

INDEX = "index.txt"


def read_document():
    wanted = request.args.get("document")
    handle = codecs.open(f"{helpers.utils.DOCUMENTS_DIR}/{INDEX}", "r", "utf-8")
    body = handle.read()
    return body if wanted is None else body[: len(wanted)]
